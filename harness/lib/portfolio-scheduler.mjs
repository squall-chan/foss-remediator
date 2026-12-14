import fs from 'node:fs';
import path from 'node:path';
import { parsePomHierarchy } from './maven-bom-resolver.mjs';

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
    maxConcurrency = 4,
    verifyBuild = false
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

    // Within a wave, prioritize Parent/BOM producer repos first so if concurrency < wave size,
    // high-fanout parents finish earliest!
    ready.sort((a, b) => {
      const na = nodes.get(a);
      const nb = nodes.get(b);
      if (nb.downstreamConsumers.length !== na.downstreamConsumers.length) {
        return nb.downstreamConsumers.length - na.downstreamConsumers.length;
      }
      return na.appName.localeCompare(nb.appName);
    });

    const waveIndex = waves.length;
    const waveNodes = ready.map((r) => nodes.get(r));
    const mavenCount = waveNodes.filter((n) => n.ecosystem === 'java-maven').length;
    // Adaptive wave concurrency: cap concurrent real Maven builds to avoid ~/.m2 lock contention
    const recommendedConcurrency =
      verifyBuild && mavenCount >= 2
        ? Math.max(1, Math.min(maxConcurrency, 2))
        : Math.max(1, Math.min(maxConcurrency, ready.length));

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
        downstreamCount: n.downstreamConsumers.length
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

  return {
    strategy: waves.length > 1 ? 'ADAPTIVE_DAG_WAVES' : 'PARALLEL_SINGLE_WAVE',
    totalRepos: nodes.size,
    totalWaves: waves.length,
    totalDependencyEdges: edges.length,
    maxConcurrency,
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
 * AIMD (Additive Increase / Multiplicative Decrease) Dynamic Concurrency Controller.
 * Adapts live parallelism within and across waves when workers encounter Nexus throttling,
 * quarantine storms, timeouts, or build failures.
 */
export class AdaptiveConcurrencyController {
  constructor({ maxConcurrency = 4, initialConcurrency = null, minConcurrency = 1 } = {}) {
    this.maxConcurrency = Math.max(1, Number(maxConcurrency) || 4);
    this.minConcurrency = Math.max(1, Number(minConcurrency) || 1);
    this.currentLimit = Math.max(
      this.minConcurrency,
      Math.min(this.maxConcurrency, Number(initialConcurrency) || this.maxConcurrency)
    );
    this.consecutiveSuccesses = 0;
    this.events = [];
  }

  recordSuccess({ appName, durationMs = 0 } = {}) {
    this.consecutiveSuccesses += 1;
    // Additive increase after 2 consecutive healthy completions if previously throttled
    if (this.consecutiveSuccesses >= 2 && this.currentLimit < this.maxConcurrency) {
      const prev = this.currentLimit;
      this.currentLimit = Math.min(this.maxConcurrency, this.currentLimit + 1);
      this.consecutiveSuccesses = 0;
      this.events.push({
        type: 'RAMP_UP',
        from: prev,
        to: this.currentLimit,
        reason: `Healthy completions (${appName || 'worker'}, ${durationMs}ms); increasing concurrency`
      });
    }
  }

  recordFailureOrThrottle({ appName, reason = 'worker failure or registry throttle' } = {}) {
    this.consecutiveSuccesses = 0;
    if (this.currentLimit > this.minConcurrency) {
      const prev = this.currentLimit;
      this.currentLimit = Math.max(this.minConcurrency, Math.floor(this.currentLimit / 2));
      this.events.push({
        type: 'THROTTLE_DOWN',
        from: prev,
        to: this.currentLimit,
        reason: `Backoff triggered by ${appName || 'worker'}: ${reason}`
      });
    }
  }

  getSummary() {
    return {
      maxConcurrency: this.maxConcurrency,
      finalConcurrency: this.currentLimit,
      throttleDownCount: this.events.filter((e) => e.type === 'THROTTLE_DOWN').length,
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
