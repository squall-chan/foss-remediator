/**
 * SOTA SQLite Storage Engine Tuner, Prepared Statement Cache & Query-Plan Auditor (v10.0)
 *
 * Zero-dependency database optimization layer shared across `foss-ledger.sqlite`,
 * `code-graph.sqlite`, and `sqlite-schema-reconciler.mjs`:
 *
 *   1. Engine PRAGMA Tuning:
 *      - Fresh DBs: 8 KiB page_size (ideal for JSON + covering indexes) & INCREMENTAL auto_vacuum
 *      - Writable: WAL mode, synchronous=NORMAL, foreign_keys=ON, busy_timeout=15000ms,
 *        temp_store=MEMORY, 64 MiB page cache, 256 MiB mmap I/O (guarded for Hyper-V/DrvFs),
 *        bounded wal_autocheckpoint=1000 & journal_size_limit=64 MiB
 *      - Read-Only: query_only=ON, 15s busy_timeout, in-RAM temp_store & page cache
 *   2. Per-Connection Prepared Statement LRU Cache (`createPreparedStatementCache`)
 *   3. Incremental Planner Statistics & Maintenance (`PRAGMA optimize`, `ANALYZE`, WAL checkpoint,
 *      `PRAGMA incremental_vacuum`)
 *   4. Automated `EXPLAIN QUERY PLAN` Auditor & DB Health Telemetry (`auditSqliteQueryPlans`,
 *      `inspectSqliteHealth`)
 */

const DEFAULT_CACHE_SIZE_KIB = 65536; // 64 MiB
const DEFAULT_MMAP_SIZE_BYTES = 268435456; // 256 MiB
const DEFAULT_BUSY_TIMEOUT_MS = 15000;
const DEFAULT_WAL_AUTOCHECKPOINT = 1000;
const DEFAULT_JOURNAL_SIZE_LIMIT_BYTES = 67108864; // 64 MiB
const DEFAULT_PAGE_SIZE = 8192; // 8 KiB

function safeExecPragma(db, sql) {
  try {
    db.exec(sql);
    return true;
  } catch {
    return false;
  }
}

function safeReadPragma(db, pragmaName) {
  try {
    const row = db.prepare(`PRAGMA ${pragmaName}`).get();
    if (!row || typeof row !== 'object') return null;
    const vals = Object.values(row);
    return vals.length > 0 ? vals[0] : null;
  } catch {
    return null;
  }
}

/**
 * Applies SOTA SQLite PRAGMAs safely for writable or read-only connections, respecting
 * Hyper-V / 9p / DrvFs runtime strategies (`sqliteStrategy.preferJournalMode`, `disableMmap`).
 */
export function applySotaSqlitePragmas(
  db,
  {
    readonly = false,
    sqliteStrategy = null,
    cacheSizeKiB = DEFAULT_CACHE_SIZE_KIB,
    mmapSizeBytes = DEFAULT_MMAP_SIZE_BYTES,
    busyTimeoutMs = DEFAULT_BUSY_TIMEOUT_MS,
    walAutoCheckpoint = DEFAULT_WAL_AUTOCHECKPOINT,
    journalSizeLimitBytes = DEFAULT_JOURNAL_SIZE_LIMIT_BYTES,
    pageSize = DEFAULT_PAGE_SIZE,
    enableForeignKeys = true
  } = {}
) {
  // On Windows (win32), SQLite mmap sections (MapViewOfFile) can retain OS file locks past close()
  // causing EPERM on directory cleanup/rename, while Windows File Cache Manager + 64 MiB SQLite
  // page cache already keep hot pages resident in RAM. Enable mmap_size on Linux/macOS (non-Hyper-V/DrvFs).
  const effectiveMmap =
    sqliteStrategy?.disableMmap || process.platform === 'win32'
      ? 0
      : Math.max(0, Number(mmapSizeBytes) || 0);
  const effectiveCache = Math.max(2048, Number(cacheSizeKiB) || DEFAULT_CACHE_SIZE_KIB);
  const effectiveBusy = Math.max(1000, Number(busyTimeoutMs) || DEFAULT_BUSY_TIMEOUT_MS);

  if (readonly) {
    safeExecPragma(db, 'PRAGMA query_only = ON;');
    safeExecPragma(db, `PRAGMA busy_timeout = ${effectiveBusy};`);
    safeExecPragma(db, 'PRAGMA temp_store = MEMORY;');
    safeExecPragma(db, `PRAGMA cache_size = -${effectiveCache};`);
    safeExecPragma(db, `PRAGMA mmap_size = ${effectiveMmap};`);
    return {
      readonly: true,
      queryOnly: Boolean(safeReadPragma(db, 'query_only')),
      cacheSize: safeReadPragma(db, 'cache_size'),
      mmapSize: safeReadPragma(db, 'mmap_size'),
      busyTimeout: safeReadPragma(db, 'busy_timeout')
    };
  }

  // Only adjust page_size & auto_vacuum on brand-new empty databases (page_count === 0)
  const existingPages = Number(safeReadPragma(db, 'page_count') || 0);
  if (existingPages === 0) {
    const validPageSize = [4096, 8192, 16384].includes(Number(pageSize)) ? Number(pageSize) : DEFAULT_PAGE_SIZE;
    safeExecPragma(db, `PRAGMA page_size = ${validPageSize};`);
    safeExecPragma(db, 'PRAGMA auto_vacuum = INCREMENTAL;');
  }

  const preferJournal = sqliteStrategy?.preferJournalMode === 'DELETE' ? 'DELETE' : 'WAL';
  safeExecPragma(db, `PRAGMA journal_mode = ${preferJournal};`);
  safeExecPragma(db, 'PRAGMA synchronous = NORMAL;');
  if (enableForeignKeys) {
    safeExecPragma(db, 'PRAGMA foreign_keys = ON;');
  }
  safeExecPragma(db, `PRAGMA busy_timeout = ${effectiveBusy};`);
  safeExecPragma(db, 'PRAGMA temp_store = MEMORY;');
  safeExecPragma(db, `PRAGMA cache_size = -${effectiveCache};`);
  safeExecPragma(db, `PRAGMA mmap_size = ${effectiveMmap};`);
  if (preferJournal === 'WAL') {
    safeExecPragma(db, `PRAGMA wal_autocheckpoint = ${Math.max(100, Number(walAutoCheckpoint) || DEFAULT_WAL_AUTOCHECKPOINT)};`);
    safeExecPragma(db, `PRAGMA journal_size_limit = ${Math.max(1048576, Number(journalSizeLimitBytes) || DEFAULT_JOURNAL_SIZE_LIMIT_BYTES)};`);
  }

  return {
    readonly: false,
    journalMode: String(safeReadPragma(db, 'journal_mode') || preferJournal).toUpperCase(),
    synchronous: safeReadPragma(db, 'synchronous'),
    foreignKeys: Boolean(safeReadPragma(db, 'foreign_keys')),
    pageSize: Number(safeReadPragma(db, 'page_size') || 0),
    cacheSize: Number(safeReadPragma(db, 'cache_size') || 0),
    mmapSize: Number(safeReadPragma(db, 'mmap_size') || 0),
    busyTimeout: Number(safeReadPragma(db, 'busy_timeout') || 0),
    tempStore: safeReadPragma(db, 'temp_store')
  };
}

/**
 * Per-connection LRU prepared-statement cache so repeated hot queries & batched upserts
 * pay zero SQL parse/plan compilation overhead.
 */
export function createPreparedStatementCache(db, { maxEntries = 256 } = {}) {
  const map = new Map();
  const cap = Math.max(16, Number(maxEntries) || 256);
  let hits = 0;
  let misses = 0;

  return {
    prepare(sql) {
      const key = String(sql);
      if (map.has(key)) {
        hits += 1;
        const stmt = map.get(key);
        // Refresh LRU recency
        map.delete(key);
        map.set(key, stmt);
        return stmt;
      }
      misses += 1;
      const stmt = db.prepare(key);
      if (map.size >= cap) {
        const oldestKey = map.keys().next().value;
        map.delete(oldestKey);
      }
      map.set(key, stmt);
      return stmt;
    },
    clear() {
      map.clear();
    },
    stats() {
      const total = hits + misses;
      return {
        size: map.size,
        maxEntries: cap,
        hits,
        misses,
        hitRatePct: total > 0 ? Number(((hits * 100) / total).toFixed(1)) : 0
      };
    }
  };
}

/**
 * Runs SOTA SQLite maintenance:
 *   - `PRAGMA optimize;` (incremental SQLite planner stats refresh — <1ms on close / post-ingest)
 *   - Optional full `ANALYZE;` (populates/refreshes `sqlite_stat1` across all indexes)
 *   - Optional `PRAGMA wal_checkpoint(PASSIVE|TRUNCATE);`
 *   - Optional `PRAGMA incremental_vacuum(N);`
 */
export function runSqliteMaintenance(
  db,
  {
    readonly = false,
    fullAnalyze = false,
    walCheckpoint = false,
    checkpointMode = 'PASSIVE',
    incrementalVacuumPages = 0
  } = {}
) {
  if (readonly) {
    return { skipped: true, reason: 'read-only connection' };
  }
  const t0 = Date.now();
  const actions = [];

  if (fullAnalyze) {
    if (safeExecPragma(db, 'ANALYZE;')) actions.push('ANALYZE');
  }
  if (safeExecPragma(db, 'PRAGMA optimize;')) {
    actions.push('PRAGMA_OPTIMIZE');
  }

  let checkpointResult = null;
  if (walCheckpoint) {
    const mode = ['PASSIVE', 'FULL', 'RESTART', 'TRUNCATE'].includes(String(checkpointMode).toUpperCase())
      ? String(checkpointMode).toUpperCase()
      : 'PASSIVE';
    try {
      checkpointResult = db.prepare(`PRAGMA wal_checkpoint(${mode})`).get() || null;
      actions.push(`WAL_CHECKPOINT_${mode}`);
    } catch {
      // ignore if journal_mode != WAL
    }
  }

  const vacPages = Math.max(0, Number(incrementalVacuumPages) || 0);
  if (vacPages > 0) {
    if (safeExecPragma(db, `PRAGMA incremental_vacuum(${vacPages});`)) {
      actions.push(`INCREMENTAL_VACUUM_${vacPages}`);
    }
  }

  return {
    skipped: false,
    actions,
    checkpointResult,
    durationMs: Date.now() - t0
  };
}

/**
 * Runs `EXPLAIN QUERY PLAN` on a list of named SQL queries and classifies whether each query
 * executes via B-tree index seeks / covering indexes or falls back to a full table scan.
 */
export function auditSqliteQueryPlans(db, queries = []) {
  const results = [];
  for (const q of queries) {
    const name = q.name || 'unnamed';
    const sql = String(q.sql || '').trim();
    const params = Array.isArray(q.params) ? q.params : [];
    const allowScanTables = new Set((q.allowScanTables || []).map((t) => String(t).toLowerCase()));
    try {
      const planRows = db.prepare(`EXPLAIN QUERY PLAN ${sql}`).all(...params);
      const details = planRows.map((r) => String(r.detail || ''));
      const coroutineNames = new Set();
      for (const d of details) {
        const cm = d.match(/\bCO-ROUTINE\s+([A-Za-z_][A-Za-z0-9_]*)\b/i);
        if (cm) coroutineNames.add(cm[1].toLowerCase());
      }
      const usesCoveringIndex = details.some((d) => /USING COVERING INDEX/i.test(d));
      const usesIndex = details.some((d) => /USING (?:COVERING |INTEGER |PRIMARY )?INDEX|SEARCH .+ USING/i.test(d));
      const unexpectedFullScans = [];
      for (const d of details) {
        const m = d.match(/\bSCAN\s+([A-Za-z_][A-Za-z0-9_]*)\b/i);
        if (!m) continue;
        const tbl = m[1].toLowerCase();
        // Ignore streaming co-routine output pipes (whose internal steps are already audited above)
        // and explicitly whitelisted tiny constant/subquery scans
        if (tbl === 'subquery' || tbl === 'constant' || coroutineNames.has(tbl) || allowScanTables.has(tbl)) continue;
        if (/USING COVERING INDEX/i.test(d)) continue;
        unexpectedFullScans.push(d);
      }
      results.push({
        name,
        ok: unexpectedFullScans.length === 0,
        usesIndex,
        usesCoveringIndex,
        unexpectedFullScans,
        planSteps: details
      });
    } catch (err) {
      results.push({
        name,
        ok: false,
        usesIndex: false,
        usesCoveringIndex: false,
        unexpectedFullScans: [],
        error: err.message,
        planSteps: []
      });
    }
  }
  return {
    totalQueries: results.length,
    allIndexed: results.every((r) => r.ok),
    coveringIndexCount: results.filter((r) => r.usesCoveringIndex).length,
    queries: results
  };
}

/**
 * Returns SOTA storage engine health, schema/index counts, `sqlite_stat1` readiness,
 * and canonical query-plan verification for a SQLite database connection.
 */
export function inspectSqliteHealth(db, { canonicalQueries = [] } = {}) {
  const pageSize = Number(safeReadPragma(db, 'page_size') || 0);
  const pageCount = Number(safeReadPragma(db, 'page_count') || 0);
  const freelistCount = Number(safeReadPragma(db, 'freelist_count') || 0);
  const journalMode = String(safeReadPragma(db, 'journal_mode') || 'unknown').toUpperCase();
  const synchronous = safeReadPragma(db, 'synchronous');
  const cacheSize = Number(safeReadPragma(db, 'cache_size') || 0);
  const mmapSize = Number(safeReadPragma(db, 'mmap_size') || 0);
  const tempStore = safeReadPragma(db, 'temp_store');
  const foreignKeys = Boolean(safeReadPragma(db, 'foreign_keys'));
  const autoVacuum = Number(safeReadPragma(db, 'auto_vacuum') || 0);
  const userVersion = Number(safeReadPragma(db, 'user_version') || 0);

  const masterCounts = db
    .prepare(
      `SELECT type, COUNT(*) AS cnt FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' GROUP BY type`
    )
    .all();
  const countsByType = Object.fromEntries(masterCounts.map((r) => [r.type, Number(r.cnt || 0)]));

  const hasStat1 = Boolean(
    db.prepare(`SELECT 1 AS ok FROM sqlite_master WHERE type = 'table' AND name = 'sqlite_stat1'`).get()
  );
  let stat1Entries = 0;
  if (hasStat1) {
    try {
      stat1Entries = Number(db.prepare('SELECT COUNT(*) AS c FROM sqlite_stat1').get()?.c || 0);
    } catch {
      stat1Entries = 0;
    }
  }

  const queryPlanAudit = canonicalQueries.length > 0 ? auditSqliteQueryPlans(db, canonicalQueries) : null;

  return {
    userVersion,
    journalMode,
    synchronous,
    foreignKeys,
    tempStore,
    autoVacuum,
    pageSize,
    pageCount,
    freelistCount,
    estimatedSizeBytes: pageSize * pageCount,
    cacheSizeKiB: cacheSize < 0 ? Math.abs(cacheSize) : Math.round((cacheSize * pageSize) / 1024),
    mmapSizeBytes: mmapSize,
    tableCount: countsByType.table || 0,
    indexCount: countsByType.index || 0,
    viewCount: countsByType.view || 0,
    triggerCount: countsByType.trigger || 0,
    hasSqliteStat1: hasStat1,
    stat1Entries,
    ...(queryPlanAudit ? { queryPlanAudit } : {})
  };
}
