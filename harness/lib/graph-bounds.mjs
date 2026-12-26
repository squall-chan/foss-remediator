/**
 * Canonical Hard Graph-Traversal & Context-Size Safety Bounds (Principle #5 & #15)
 *
 * Prevents dense enterprise monorepos (10k+ files, utility/barrel hubs, diamond BOM graphs,
 * or cyclic call chains) from triggering exponential graph fan-out or multi-GB context bloat.
 *
 * Every graph engine across the harness (`code-graph-sqlite`, `repo-map`, `native-reachability`,
 * `architectural-narrative`, `cyber-ontology`, `graph-advisor`) MUST enforce:
 *   1. Hard `maxDepth` ceiling (prevents deep path recursion / exponential CTE blowup)
 *   2. Hard `maxVisitedNodes` / `maxEdgesPerNode` budget (guarantees bounded O(V) RAM & latency)
 *   3. Hard `maxPaths` & `maxContextBytes` caps (guarantees serialized LLM/report context <= 512 KB)
 *   4. Explicit `truncated` metadata so fail-closed reachability NEVER mistakes truncation for safe!
 */

export const GRAPH_TRAVERSAL_BOUNDS = Object.freeze({
  DEFAULT_CALL_CHAIN_MAX_DEPTH: 4,
  HARD_CALL_CHAIN_MAX_DEPTH: 6,

  DEFAULT_DEP_GRAPH_MAX_DEPTH: 6,
  HARD_DEP_GRAPH_MAX_DEPTH: 8,

  DEFAULT_CROSS_FILE_MAX_HOPS: 2,
  HARD_CROSS_FILE_MAX_HOPS: 3,

  DEFAULT_MAX_VISITED_NODES: 250,
  HARD_MAX_VISITED_NODES: 500,

  DEFAULT_MAX_BRANCHES_PER_NODE: 32,
  HARD_MAX_BRANCHES_PER_NODE: 64,

  DEFAULT_MAX_PATHS: 24,
  HARD_MAX_PATHS: 60,

  DEFAULT_MAX_CALL_SITES: 25,
  HARD_MAX_CALL_SITES: 50,

  DEFAULT_MAX_INDEXED_FILES: 15_000,
  HARD_MAX_INDEXED_FILES: 25_000,

  DEFAULT_MAX_REFS_PER_FILE: 250,
  DEFAULT_MAX_EDGES_PER_FILE: 400,

  DEFAULT_MAX_CONTEXT_BYTES: 512 * 1024, // 512 KB hard context cap — NEVER gigabytes!
  HARD_MAX_CONTEXT_BYTES: 2 * 1024 * 1024 // 2 MB absolute ceiling even if caller overrides
});

function envInt(name, fallback) {
  const raw = process.env[name];
  if (raw == null || raw === '') return fallback;
  const n = Number(raw);
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : fallback;
}

export function clampInt(val, min, max, fallback) {
  const n = val == null || val === '' ? fallback : Number(val);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(max, Math.floor(n)));
}

/**
 * Resolves safely clamped traversal bounds for a specific graph domain:
 * `'call-chain' | 'dependency-graph' | 'cross-file' | 'code-index'`.
 */
export function resolveGraphBounds(kind = 'call-chain', overrides = {}) {
  const B = GRAPH_TRAVERSAL_BOUNDS;
  if (kind === 'dependency-graph') {
    const defaultDepth = envInt('FOSS_GRAPH_DEP_MAX_DEPTH', B.DEFAULT_DEP_GRAPH_MAX_DEPTH);
    return {
      maxDepth: clampInt(overrides.maxDepth, 1, B.HARD_DEP_GRAPH_MAX_DEPTH, Math.min(defaultDepth, B.HARD_DEP_GRAPH_MAX_DEPTH)),
      maxVisitedNodes: clampInt(overrides.maxVisitedNodes, 10, B.HARD_MAX_VISITED_NODES, envInt('FOSS_GRAPH_MAX_VISITED', B.DEFAULT_MAX_VISITED_NODES)),
      maxBranchesPerNode: clampInt(overrides.maxBranchesPerNode, 4, B.HARD_MAX_BRANCHES_PER_NODE, B.DEFAULT_MAX_BRANCHES_PER_NODE),
      maxPaths: clampInt(overrides.maxPaths, 1, B.HARD_MAX_PATHS, B.DEFAULT_MAX_PATHS),
      maxContextBytes: clampInt(overrides.maxContextBytes, 4096, B.HARD_MAX_CONTEXT_BYTES, B.DEFAULT_MAX_CONTEXT_BYTES)
    };
  }
  if (kind === 'cross-file') {
    const defaultHops = envInt('FOSS_GRAPH_CROSS_FILE_HOPS', B.DEFAULT_CROSS_FILE_MAX_HOPS);
    return {
      maxDepth: clampInt(overrides.maxDepth ?? overrides.maxHops, 1, B.HARD_CROSS_FILE_MAX_HOPS, Math.min(defaultHops, B.HARD_CROSS_FILE_MAX_HOPS)),
      maxVisitedNodes: clampInt(overrides.maxVisitedNodes, 10, B.HARD_MAX_VISITED_NODES, envInt('FOSS_GRAPH_MAX_VISITED', B.DEFAULT_MAX_VISITED_NODES)),
      maxBranchesPerNode: clampInt(overrides.maxBranchesPerNode, 4, B.HARD_MAX_BRANCHES_PER_NODE, B.DEFAULT_MAX_BRANCHES_PER_NODE),
      maxPaths: clampInt(overrides.maxPaths, 1, B.HARD_MAX_PATHS, B.DEFAULT_MAX_PATHS),
      maxContextBytes: clampInt(overrides.maxContextBytes, 4096, B.HARD_MAX_CONTEXT_BYTES, B.DEFAULT_MAX_CONTEXT_BYTES)
    };
  }
  if (kind === 'code-index') {
    return {
      maxFiles: clampInt(overrides.maxFiles, 100, B.HARD_MAX_INDEXED_FILES, envInt('FOSS_GRAPH_MAX_FILES', B.DEFAULT_MAX_INDEXED_FILES)),
      maxRefsPerFile: clampInt(overrides.maxRefsPerFile, 20, 1000, B.DEFAULT_MAX_REFS_PER_FILE),
      maxEdgesPerFile: clampInt(overrides.maxEdgesPerFile, 20, 1000, B.DEFAULT_MAX_EDGES_PER_FILE),
      maxContextBytes: clampInt(overrides.maxContextBytes, 4096, B.HARD_MAX_CONTEXT_BYTES, B.DEFAULT_MAX_CONTEXT_BYTES)
    };
  }
  // default: 'call-chain'
  const defaultDepth = envInt('FOSS_GRAPH_CALL_MAX_DEPTH', B.DEFAULT_CALL_CHAIN_MAX_DEPTH);
  return {
    maxDepth: clampInt(overrides.maxDepth, 1, B.HARD_CALL_CHAIN_MAX_DEPTH, Math.min(defaultDepth, B.HARD_CALL_CHAIN_MAX_DEPTH)),
    maxVisitedNodes: clampInt(overrides.maxVisitedNodes, 10, B.HARD_MAX_VISITED_NODES, envInt('FOSS_GRAPH_MAX_VISITED', B.DEFAULT_MAX_VISITED_NODES)),
    maxBranchesPerNode: clampInt(overrides.maxBranchesPerNode, 4, B.HARD_MAX_BRANCHES_PER_NODE, B.DEFAULT_MAX_BRANCHES_PER_NODE),
    maxPaths: clampInt(overrides.maxPaths, 1, B.HARD_MAX_PATHS, B.DEFAULT_MAX_PATHS),
    maxCallSites: clampInt(overrides.maxCallSites, 1, B.HARD_MAX_CALL_SITES, B.DEFAULT_MAX_CALL_SITES),
    maxContextBytes: clampInt(overrides.maxContextBytes, 4096, B.HARD_MAX_CONTEXT_BYTES, B.DEFAULT_MAX_CONTEXT_BYTES)
  };
}

/**
 * Generic O(min(V, maxVisitedNodes)) bounded breadth-first traversal with hard depth,
 * branch fan-out, and visited-node caps. Uses index pointer (`head++`) instead of `Array.shift()`
 * to stay strictly O(1) per dequeue even on dense graphs.
 */
export function runBoundedBfs({
  seeds = [],
  getNeighbors,
  maxDepth = GRAPH_TRAVERSAL_BOUNDS.DEFAULT_CALL_CHAIN_MAX_DEPTH,
  maxVisitedNodes = GRAPH_TRAVERSAL_BOUNDS.DEFAULT_MAX_VISITED_NODES,
  maxBranchesPerNode = GRAPH_TRAVERSAL_BOUNDS.DEFAULT_MAX_BRANCHES_PER_NODE,
  onVisit = null
} = {}) {
  const visited = new Set();
  const queue = [];
  let truncated = false;
  let truncationReason = null;

  for (const seed of seeds) {
    const key = typeof seed === 'object' && seed !== null ? seed.id : seed;
    if (key == null || visited.has(key)) continue;
    if (visited.size >= maxVisitedNodes) {
      truncated = true;
      truncationReason = `MAX_VISITED_NODES(${maxVisitedNodes})`;
      break;
    }
    visited.add(key);
    queue.push({ id: key, depth: 0, meta: typeof seed === 'object' && seed !== null ? seed : null, path: [key] });
  }

  let head = 0;
  while (head < queue.length) {
    const cur = queue[head++];
    if (typeof onVisit === 'function') {
      const stop = onVisit(cur);
      if (stop === false) break;
    }
    if (cur.depth >= maxDepth) {
      continue;
    }
    const rawNeighbors = typeof getNeighbors === 'function' ? getNeighbors(cur) || [] : [];
    let pushedFromNode = 0;
    for (const nb of rawNeighbors) {
      if (pushedFromNode >= maxBranchesPerNode) {
        truncated = true;
        truncationReason = truncationReason || `MAX_BRANCHES_PER_NODE(${maxBranchesPerNode})`;
        break;
      }
      const nbId = typeof nb === 'object' && nb !== null ? nb.id : nb;
      if (nbId == null || visited.has(nbId)) continue;
      if (visited.size >= maxVisitedNodes) {
        truncated = true;
        truncationReason = `MAX_VISITED_NODES(${maxVisitedNodes})`;
        break;
      }
      visited.add(nbId);
      pushedFromNode += 1;
      queue.push({
        id: nbId,
        depth: cur.depth + 1,
        meta: typeof nb === 'object' && nb !== null ? nb : null,
        path: [...cur.path, nbId]
      });
    }
    if (visited.size >= maxVisitedNodes) break;
  }

  return {
    visitedCount: visited.size,
    visited,
    nodes: queue,
    maxDepth,
    maxVisitedNodes,
    truncated,
    truncationReason
  };
}
