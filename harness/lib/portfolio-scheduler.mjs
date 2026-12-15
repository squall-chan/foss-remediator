import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { parsePomHierarchy } from './maven-bom-resolver.mjs';

/**
 * Estimates per-worker RAM footprint based on repo ecosystem and whether native builds run.
 * Enables heterogeneous memory accounting so lightweight JS/Python workers are not penalized
 * by JVM/Maven memory budgets inside mixed portfolios.
 */
export function estimateWorkerMemoryMb(ecosystem, verifyBuild = false) {
  if (!verifyBuild) return 256;
  return ecosystem === 'java-maven' || ecosystem === 'java-gradle' ? 1536 : 768;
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
  requestedConcurrency = 'auto',
  hardCeiling = 16,
  systemProbe = null
} = {}) {
  const sample =
    typeof systemProbe === 'function'
      ? systemProbe()
      : {
          cpuCount: typeof os.availableParallelism === 'function' ? os.availableParallelism() : (os.cpus()?.length || 2),
          totalMemMb: Math.round(os.totalmem() / (1024 * 1024)),
          freeMemMb: Math.round(os.freemem() / (1024 * 1024)),
          loadAvg1m: os.loadavg?.()?.[0] || 0
        };

  const cpuCount = Math.max(1, Number(sample.cpuCount) || 2);
  const totalMemMb = Math.max(512, Number(sample.totalMemMb) || 4096);
  const freeMemMb = Math.max(0, Number(sample.freeMemMb) || Math.round(totalMemMb * 0.5));
  const loadAvg1m = Math.max(0, Number(sample.loadAvg1m) || 0);

  // Reserve >= 15% of total RAM (min 1024 MB, capped at 40% of total RAM on tiny VMs) for OS/IDE stability
  const reserveMemMb = Math.min(Math.round(totalMemMb * 0.4), Math.max(1024, Math.round(totalMemMb * 0.15)));
  const availableForWorkersMb = Math.max(0, freeMemMb - reserveMemMb);

  // Per-worker memory footprint depends on whether native builds (especially JVM/Maven) are executing
  const perWorkerMb = !verifyBuild ? 256 : hasJvmRepos ? 1536 : 768;

  // CPU headroom: keep 1 core free for OS/coordinator; for I/O-bound static triage allow 2x oversubscription
  const idleCores = loadAvg1m > 0 ? Math.max(1, Math.floor(cpuCount - Math.min(loadAvg1m, cpuCount - 1))) : Math.max(1, cpuCount - 1);
  const cpuBound = !verifyBuild ? Math.max(2, idleCores * 2) : idleCores;
  const memBound = Math.max(1, Math.floor(availableForWorkersMb / perWorkerMb));

  const headroomMax = Math.max(1, Math.min(cpuBound, memBound, Math.max(1, Number(hardCeiling) || 16)));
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
    cpuCount,
    loadAvg1m: Number(loadAvg1m.toFixed(2)),
    totalMemMb,
    freeMemMb,
    reserveMemMb,
    availableForWorkersMb,
    perWorkerMb,
    cpuBound,
    memBound,
    headroomMax,
    requestedConcurrency: explicitCap,
    computedConcurrency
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

    // Also register child module coordinates for multi-module Maven aggregators
    for (const mod of bomGraph.modules || []) {
      const modPom = path.join(repoDir, mod, 'pom.xml');
      if (fs.existsSync(modPom)) {
        try {
          const modGraph = parsePomHierarchy(fs.readFileSync(modPom, 'utf8'), { repoDir, pomPath: `${mod}/pom.xml` });
          const g = modGraph.project?.group || bomGraph.project?.group;
          const a = modGraph.project?.name;
          if (g && a) {
            produces.push({
              artifactKey: `${g}:${a}`,
              version: modGraph.project?.version || bomGraph.project?.version || null,
              packaging: modGraph.project?.packaging || 'jar'
            });
          }
        } catch {
          // Ignore malformed sub-module pom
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
    systemProbe = null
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

  // Compute critical-path depth (longest downstream chain, HEFT / Coffman-Graham priority)
  // so high-depth parent BOM chains always launch first and minimize portfolio makespan.
  const criticalPathMemo = new Map();
  const visiting = new Set();
  const computeCriticalPath = (repoUrl) => {
    if (criticalPathMemo.has(repoUrl)) return criticalPathMemo.get(repoUrl);
    if (visiting.has(repoUrl)) return 0; // cycle safety
    visiting.add(repoUrl);
    let maxChild = 0;
    for (const e of adj.get(repoUrl) || []) {
      maxChild = Math.max(maxChild, 1 + computeCriticalPath(e.downstreamRepoUrl));
    }
    visiting.delete(repoUrl);
    criticalPathMemo.set(repoUrl, maxChild);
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

    // Within a wave, prioritize critical-path length first (HEFT), then fan-out (downstreamConsumers),
    // so multi-tier Parent/BOM chains launch earliest and finish fastest!
    ready.sort((a, b) => {
      const cpDiff = (criticalPathMemo.get(b) || 0) - (criticalPathMemo.get(a) || 0);
      if (cpDiff !== 0) return cpDiff;
      const na = nodes.get(a);
      const nb = nodes.get(b);
      if (nb.downstreamConsumers.length !== na.downstreamConsumers.length) {
        return nb.downstreamConsumers.length - na.downstreamConsumers.length;
      }
      return na.appName.localeCompare(nb.appName);
    });

    const waveIndex = waves.length;
    const waveNodes = ready.map((r) => nodes.get(r));
    const hasJvmInWave = waveNodes.some((n) => n.ecosystem === 'java-maven' || n.ecosystem === 'java-gradle');
    const waveHeadroom = computeAdaptiveConcurrencyFromHeadroom({
      verifyBuild,
      hasJvmRepos: hasJvmInWave,
      requestedConcurrency: maxConcurrency,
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
  const headroom = computeAdaptiveConcurrencyFromHeadroom({
    verifyBuild,
    hasJvmRepos: hasAnyJvm,
    requestedConcurrency: maxConcurrency,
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
    systemProbe = null,
    onEvent = null
  } = {}) {
    this.verifyBuild = Boolean(verifyBuild);
    this.hasJvmRepos = Boolean(hasJvmRepos);
    this.systemProbe = systemProbe;
    this.onEvent = typeof onEvent === 'function' ? onEvent : null;
    this.requestedConcurrency = maxConcurrency;
    this.initialHeadroom = computeAdaptiveConcurrencyFromHeadroom({
      verifyBuild: this.verifyBuild,
      hasJvmRepos: this.hasJvmRepos,
      requestedConcurrency: maxConcurrency,
      systemProbe: this.systemProbe
    });
    this.maxConcurrency = this.initialHeadroom.computedConcurrency;
    this.minConcurrency = Math.max(1, Number(minConcurrency) || 1);
    this.currentLimit = Math.max(
      this.minConcurrency,
      Math.min(this.maxConcurrency, Number(initialConcurrency) || this.maxConcurrency)
    );
    this.consecutiveSuccesses = 0;
    this.events = [];
  }

  /**
   * Re-samples live CPU & memory headroom mid-wave:
   * - Scales down immediately if free RAM drops below headroom budget (prevents OOM).
   * - Allows scaling ceiling back up when RAM/CPU frees up so waves finish at maximum safe speed.
   */
  refreshFromHeadroom() {
    const sample = computeAdaptiveConcurrencyFromHeadroom({
      verifyBuild: this.verifyBuild,
      hasJvmRepos: this.hasJvmRepos,
      requestedConcurrency: this.requestedConcurrency,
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
      this.events.push(ev);
      if (this.onEvent) this.onEvent(ev);
    }
    return sample;
  }

  recordSuccess({ appName, durationMs = 0 } = {}) {
    this.consecutiveSuccesses += 1;
    const sample = this.refreshFromHeadroom();
    // Additive increase after 2 consecutive healthy completions if below live headroom ceiling
    if (this.consecutiveSuccesses >= 2 && this.currentLimit < sample.computedConcurrency) {
      const prev = this.currentLimit;
      this.currentLimit = Math.min(sample.computedConcurrency, this.currentLimit + 1);
      this.consecutiveSuccesses = 0;
      const ev = {
        type: 'RAMP_UP',
        from: prev,
        to: this.currentLimit,
        reason: `Healthy completions (${appName || 'worker'}, ${durationMs}ms) with headroom (freeMem=${sample.freeMemMb}MB); increasing concurrency`
      };
      this.events.push(ev);
      if (this.onEvent) this.onEvent(ev);
    }
  }

  recordFailureOrThrottle({ appName, reason = 'worker failure or registry throttle' } = {}) {
    this.consecutiveSuccesses = 0;
    if (this.currentLimit > this.minConcurrency) {
      const prev = this.currentLimit;
      this.currentLimit = Math.max(this.minConcurrency, Math.floor(this.currentLimit / 2));
      const ev = {
        type: 'THROTTLE_DOWN',
        from: prev,
        to: this.currentLimit,
        reason: `Backoff triggered by ${appName || 'worker'}: ${reason}`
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
            if (res?.status === 'COMPLETED' && res?.buildStatus !== 'BUILD_BLOCKED_QUARANTINE') {
              controller.recordSuccess({ appName: res.appName, durationMs: res.durationMs });
            } else if (res?.status !== 'COMPLETED' || /429|throttle|timeout|quarantine/i.test(String(res?.error || res?.buildDetail || ''))) {
              controller.recordFailureOrThrottle({
                appName: res?.appName || item?.appName,
                reason: res?.error || res?.buildStatus || 'worker error'
              });
            }
          })
          .catch((err) => {
            controller.recordFailureOrThrottle({
              appName: item?.appName,
              reason: err.message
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
 * SOTA Event-Driven Ready-Queue DAG Scheduler (Bazel / Tokio work-stealing pattern):
 * - Eliminates coarse wave-barrier straggler stalls: the instant ANY upstream Parent BOM / library
 *   finishes, its outcome is synthesized and newly unblocked consumers (`inDegree === 0`) are
 *   immediately dispatched into the active ready queue even while unrelated Wave 0 monoliths still run.
 * - Uses Critical-Path priority (HEFT) + per-repo heterogeneous memory accounting (non-JVM repos
 *   consume 768 MB / 256 MB instead of 1,536 MB) + live CPU/RAM headroom & AIMD concurrency control.
 * - Optionally overlaps speculative background pre-acquisition (`speculativeAcquireFn`) for
 *   blocked downstream repos so they launch with 0ms checkout latency once unblocked.
 */
export async function executeDagWithAdaptiveConcurrency({
  executionPlan,
  itemsByRepoUrl,
  workerFn,
  controller,
  verifyBuild = true,
  speculativeAcquireFn = null,
  maxSpeculativeIo = 2,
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
      barrierStallsAvoided: 0,
      speculativePrefetchedCount: 0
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

  const readyQueue = [];
  const blockedDownstream = [];
  for (const entry of allNodes) {
    if ((inDegree.get(entry.planNode.repoUrl) || 0) === 0) {
      readyQueue.push(entry);
    } else {
      blockedDownstream.push(entry);
    }
  }

  const sortReady = () => {
    readyQueue.sort((a, b) => {
      const cpDiff = (b.planNode.criticalPathDepth || 0) - (a.planNode.criticalPathDepth || 0);
      if (cpDiff !== 0) return cpDiff;
      const dsDiff = (b.planNode.downstreamCount || 0) - (a.planNode.downstreamCount || 0);
      if (dsDiff !== 0) return dsDiff;
      return a.planNode.appName.localeCompare(b.planNode.appName);
    });
  };
  sortReady();

  // Optional Speculative I/O Pre-Acquisition for downstream repos while Wave 0 runs on CPU
  const speculativePromises = new Map();
  let speculativePrefetchedCount = 0;
  if (typeof speculativeAcquireFn === 'function' && blockedDownstream.length > 0) {
    let specIdx = 0;
    const specWorker = async () => {
      while (specIdx < blockedDownstream.length) {
        const target = blockedDownstream[specIdx++];
        const url = target.planNode.repoUrl;
        if (speculativePromises.has(url)) continue;
        const p = Promise.resolve()
          .then(() => speculativeAcquireFn(target))
          .then((acq) => {
            if (acq) speculativePrefetchedCount++;
            return acq;
          })
          .catch(() => null);
        speculativePromises.set(url, p);
        await p;
      }
    };
    const specSlots = Math.min(Math.max(1, maxSpeculativeIo), blockedDownstream.length);
    for (let i = 0; i < specSlots; i++) {
      void specWorker();
    }
  }

  const resultsByRepoUrl = new Map();
  const upstreamOutcomes = {};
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
  let completedCount = 0;
  let activeWave0Count = 0;
  let barrierStallsAvoided = 0;

  return new Promise((resolve) => {
    const launch = () => {
      const sample =
        typeof controller.refreshFromHeadroom === 'function' ? controller.refreshFromHeadroom() : null;
      const availMemMb = sample?.availableForWorkersMb ?? Infinity;

      while (active < controller.currentLimit && readyQueue.length > 0) {
        // Pick the highest-priority ready item that fits in remaining RAM headroom (always allow at least 1 active worker)
        let pickIdx = 0;
        if (active > 0 && Number.isFinite(availMemMb)) {
          pickIdx = readyQueue.findIndex((cand) => {
            const need = cand.planNode.estimatedMemoryMb || estimateWorkerMemoryMb(cand.planNode.ecosystem, verifyBuild);
            return activeMemMb + need <= availMemMb;
          });
          if (pickIdx === -1) break;
        }

        const entry = readyQueue.splice(pickIdx, 1)[0];
        const needMemMb = entry.planNode.estimatedMemoryMb || estimateWorkerMemoryMb(entry.planNode.ecosystem, verifyBuild);
        const ws = waveStats.get(entry.waveIndex);
        if (ws) {
          if (ws.startTime == null) ws.startTime = Date.now();
          ws.repoCount += 1;
          ws.apps.push(entry.job.appName);
        }
        if (entry.waveIndex === 0) {
          activeWave0Count += 1;
        } else if (activeWave0Count > 0) {
          // A downstream wave consumer started BEFORE slow unrelated Wave 0 jobs finished!
          barrierStallsAvoided += 1;
        }

        active += 1;
        activeMemMb += needMemMb;

        const preAcquiredPromise = speculativePromises.get(entry.planNode.repoUrl) || null;
        Promise.resolve()
          .then(async () => {
            const preAcquired = preAcquiredPromise ? await preAcquiredPromise : null;
            return workerFn({
              ...entry,
              upstreamOutcomes: { ...upstreamOutcomes },
              preAcquired
            });
          })
          .then((res) => {
            resultsByRepoUrl.set(entry.planNode.repoUrl, res);
            if (ws) {
              ws.endTime = Date.now();
              if (res?.status === 'COMPLETED') ws.succeeded += 1;
              else ws.failed += 1;
            }
            if (res?.status === 'COMPLETED' && res?.buildStatus !== 'BUILD_BLOCKED_QUARANTINE') {
              controller.recordSuccess({ appName: res.appName, durationMs: res.durationMs });
            } else if (
              res?.status !== 'COMPLETED' ||
              /429|throttle|timeout|quarantine/i.test(String(res?.error || res?.buildDetail || ''))
            ) {
              controller.recordFailureOrThrottle({
                appName: res?.appName || entry.job.appName,
                reason: res?.error || res?.buildStatus || 'worker error'
              });
            }

            // Synthesize outcome immediately and unblock ready downstream consumers without waiting for wave barriers!
            if (entry.planNode.downstreamCount > 0) {
              const synthesized = synthesizeUpstreamOutcome(res, entry.planNode);
              for (const out of synthesized) {
                upstreamOutcomes[out.artifactKey.toLowerCase()] = out;
                if (ws) {
                  ws.propagatedArtifacts.push(
                    `${out.artifactKey}:${out.status}${out.plannedReleaseVersion ? `->${out.plannedReleaseVersion}` : ''}`
                  );
                }
              }
            }
          })
          .catch((err) => {
            controller.recordFailureOrThrottle({
              appName: entry.job.appName,
              reason: err.message
            });
            const failRes = {
              repoUrl: entry.planNode.repoUrl,
              appName: entry.job.appName,
              status: 'FAILED',
              error: err.message,
              cves: []
            };
            resultsByRepoUrl.set(entry.planNode.repoUrl, failRes);
            if (ws) {
              ws.endTime = Date.now();
              ws.failed += 1;
            }
            if (entry.planNode.downstreamCount > 0) {
              for (const out of synthesizeUpstreamOutcome(failRes, entry.planNode)) {
                upstreamOutcomes[out.artifactKey.toLowerCase()] = out;
              }
            }
          })
          .finally(() => {
            active -= 1;
            activeMemMb = Math.max(0, activeMemMb - needMemMb);
            if (entry.waveIndex === 0) activeWave0Count = Math.max(0, activeWave0Count - 1);
            completedCount += 1;

            let unblockedAny = false;
            const unblockedApps = [];
            for (const dsUrl of downstreamAdj.get(entry.planNode.repoUrl) || []) {
              const nextDeg = Math.max(0, (inDegree.get(dsUrl) || 1) - 1);
              inDegree.set(dsUrl, nextDeg);
              if (nextDeg === 0) {
                const dsEntry = nodeByRepoUrl.get(dsUrl);
                readyQueue.push(dsEntry);
                unblockedApps.push(dsEntry.job.appName);
                unblockedAny = true;
              }
            }
            if (unblockedAny) {
              sortReady();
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

            if (completedCount >= allNodes.length && active === 0) {
              const orderedResults = allNodes.map((n) => resultsByRepoUrl.get(n.planNode.repoUrl));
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
                barrierStallsAvoided,
                speculativePrefetchedCount
              });
            } else {
              launch();
            }
          });
      }
    };
    launch();
  });
}
