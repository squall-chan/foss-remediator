import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { resolveGraphBounds } from '../../lib/graph-bounds.mjs';
import { atomicWriteFileSync } from '../../lib/perf-cache.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DATA_DIR = path.resolve(__dirname, 'data');

let _cachedCore = null;
let _cachedPacks = null;
const _cachedExtraPacks = new Map();
const _stmtCacheByDb = new WeakMap();
const _certifiedOverlayCacheByDb = new WeakMap();

function getDbStmts(db) {
  let cached = _stmtCacheByDb.get(db);
  if (cached) return cached;
  cached = {
    upsertKnowledgeDoc: db.prepare(
      `INSERT INTO knowledge_docs (doc_id, doc_type, ecosystem, weakness_class, jurisdiction, title, content, provenance_json, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(doc_id) DO UPDATE SET
         doc_type = excluded.doc_type,
         ecosystem = excluded.ecosystem,
         weakness_class = excluded.weakness_class,
         jurisdiction = excluded.jurisdiction,
         title = excluded.title,
         content = excluded.content,
         provenance_json = excluded.provenance_json,
         updated_at = excluded.updated_at`
    ),
    upsertGraphNode: db.prepare(
      `INSERT INTO graph_nodes (node_id, node_type, label, props_json, updated_at)
       VALUES (?, ?, ?, ?, ?)
       ON CONFLICT(node_id) DO UPDATE SET
         node_type = excluded.node_type,
         label = excluded.label,
         props_json = excluded.props_json,
         updated_at = excluded.updated_at`
    ),
    registerEntityAlias: db.prepare(
      `INSERT INTO entity_aliases (alias_key, canonical_node_id, source_system, confidence, updated_at)
       VALUES (?, ?, ?, ?, ?)
       ON CONFLICT(alias_key) DO UPDATE SET
         canonical_node_id = excluded.canonical_node_id,
         source_system = excluded.source_system,
         confidence = excluded.confidence,
         updated_at = excluded.updated_at`
    ),
    selectEdge: db.prepare(
      `SELECT first_seen_date, last_seen_date, weight, props_json FROM graph_edges_current WHERE src_id = ? AND dst_id = ? AND rel_type = ? AND task_type = ?`
    ),
    insertEdge: db.prepare(
      `INSERT INTO graph_edges_current (src_id, dst_id, rel_type, task_type, first_seen_date, last_seen_date, weight, props_json)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
    ),
    insertEdgeHistoryAdded: db.prepare(
      `INSERT OR REPLACE INTO graph_edge_history (snapshot_date, change_type, src_id, dst_id, rel_type, task_type, props_json)
       VALUES (?, 'ADDED', ?, ?, ?, ?, ?)`
    ),
    updateEdge: db.prepare(
      `UPDATE graph_edges_current SET last_seen_date = ?, weight = ?, props_json = ?
       WHERE src_id = ? AND dst_id = ? AND rel_type = ? AND task_type = ?`
    ),
    selectEdgesForSource: db.prepare(
      `SELECT src_id, dst_id, rel_type, props_json FROM graph_edges_current WHERE src_id = ? AND task_type = ?`
    ),
    selectCertifiedOverlay: db.prepare(`SELECT value FROM ontology_meta WHERE key = 'certified_overlay_json'`)
  };
  _stmtCacheByDb.set(db, cached);
  return cached;
}

function sha256Text(text) {
  return crypto.createHash('sha256').update(String(text || ''), 'utf8').digest('hex');
}

function nowIso() {
  return new Date().toISOString();
}

export function loadOntologyCore() {
  if (!_cachedCore) {
    _cachedCore = JSON.parse(fs.readFileSync(path.join(DATA_DIR, 'ontology-core.json'), 'utf8'));
  }
  return _cachedCore;
}

export function loadRegulatoryPacks({ extraDir = process.env.CYBER_REGULATORY_DIR || null } = {}) {
  if (!_cachedPacks) {
    _cachedPacks = JSON.parse(fs.readFileSync(path.join(DATA_DIR, 'regulatory-packs.json'), 'utf8'));
  }
  if (!extraDir || !fs.existsSync(extraDir)) return _cachedPacks;
  if (_cachedExtraPacks.has(extraDir)) return _cachedExtraPacks.get(extraDir);

  const merged = {
    ..._cachedPacks,
    packs: { ..._cachedPacks.packs }
  };
  for (const file of fs.readdirSync(extraDir).filter((f) => f.endsWith('.json'))) {
    try {
      const overlay = JSON.parse(fs.readFileSync(path.join(extraDir, file), 'utf8'));
      if (overlay?.packs && typeof overlay.packs === 'object') {
        Object.assign(merged.packs, overlay.packs);
      } else if (overlay?.packId) {
        merged.packs[overlay.packId] = overlay;
      }
    } catch {
      // Ignore invalid overlay JSON cleanly
    }
  }
  _cachedExtraPacks.set(extraDir, merged);
  return merged;
}

/**
 * Deterministic canonicalization for Git repository URLs (strips .git, normalizes SSH -> host/path,
 * lowercases host/org/repo, and appends #subpath for monorepos).
 */
export function canonicalizeGitUrl(repoUrl, subpath = null) {
  let raw = String(repoUrl || '').trim();
  if (!raw) return null;
  // Convert git@host:org/repo.git -> host/org/repo
  const sshMatch = raw.match(/^(?:ssh:\/\/)?[^@]+@([^:/]+)[:/](.+)$/i);
  if (sshMatch) {
    raw = `${sshMatch[1]}/${sshMatch[2]}`;
  } else {
    raw = raw.replace(/^https?:\/\//i, '').replace(/^file:\/\/\/*/i, '');
  }
  raw = raw.replace(/\\/g, '/').replace(/\.git$/i, '').replace(/\/+$/, '').toLowerCase();
  const cleanSub = subpath ? String(subpath).trim().replace(/\\/g, '/').replace(/^\/+|\/+$/g, '').toLowerCase() : '';
  return cleanSub ? `git:${raw}#${cleanSub}` : `git:${raw}`;
}

export function canonicalizePurl(purlOrPkg, ecosystem = null, version = null) {
  const raw = String(purlOrPkg || '').trim();
  if (!raw) return null;
  if (raw.startsWith('pkg:')) return raw.toLowerCase();
  const ecoMap = {
    'java-maven': 'maven',
    'java-gradle': 'maven',
    'node-npm': 'npm',
    'python-pip': 'pypi',
    'go-mod': 'golang',
    'rust-cargo': 'cargo',
    'dotnet-nuget': 'nuget',
    'ruby-bundler': 'gem',
    'php-composer': 'composer'
  };
  const type = ecoMap[ecosystem] || 'generic';
  const normalizedPkg = type === 'maven' && raw.includes(':') ? raw.replace(':', '/') : raw;
  const verSuffix = version ? `@${String(version).trim()}` : '';
  return `pkg:${type}/${normalizedPkg}${verSuffix}`.toLowerCase();
}

export function stripPurlVersion(purl) {
  const raw = String(purl || '').trim();
  if (!raw) return null;
  const idx = raw.lastIndexOf('@');
  if (idx <= 4) return raw;
  return raw.slice(0, idx);
}

/**
 * Initializes the Operational Cyber Ontology, Canonical Entity Aliases, Delta-Edge Knowledge Graph,
 * and Built-in FTS5 Knowledge Index tables inside the SQLite WAL ledger.
 */
export function initOntologyAndGraphSchema(db) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS ontology_meta (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS ontology_classes (
      class_id TEXT PRIMARY KEY,
      parent_class TEXT,
      domain TEXT NOT NULL,
      description TEXT NOT NULL,
      allowed_actions_json TEXT NOT NULL DEFAULT '[]',
      forbidden_actions_json TEXT NOT NULL DEFAULT '[]',
      required_guardrails_json TEXT NOT NULL DEFAULT '[]'
    );

    CREATE TABLE IF NOT EXISTS ontology_class_closure (
      ancestor TEXT NOT NULL,
      descendant TEXT NOT NULL,
      depth INTEGER NOT NULL,
      PRIMARY KEY (ancestor, descendant)
    );
    CREATE INDEX IF NOT EXISTS idx_ont_closure_desc ON ontology_class_closure (descendant, ancestor);

    CREATE TABLE IF NOT EXISTS ontology_relations (
      rel_type TEXT PRIMARY KEY,
      src_class TEXT NOT NULL,
      dst_class TEXT NOT NULL,
      transitive INTEGER NOT NULL DEFAULT 0,
      description TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS ontology_constraints (
      constraint_id TEXT PRIMARY KEY,
      severity TEXT NOT NULL,
      control_ref TEXT,
      description TEXT NOT NULL,
      violation_sql TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS entity_aliases (
      alias_key TEXT PRIMARY KEY,
      canonical_node_id TEXT NOT NULL,
      source_system TEXT NOT NULL,
      confidence REAL NOT NULL DEFAULT 1.0,
      updated_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_aliases_canonical ON entity_aliases (canonical_node_id);

    CREATE TABLE IF NOT EXISTS graph_nodes (
      node_id TEXT PRIMARY KEY,
      node_type TEXT NOT NULL,
      label TEXT NOT NULL,
      props_json TEXT NOT NULL DEFAULT '{}',
      updated_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_graph_nodes_type ON graph_nodes (node_type);

    CREATE TABLE IF NOT EXISTS graph_edges_current (
      src_id TEXT NOT NULL,
      dst_id TEXT NOT NULL,
      rel_type TEXT NOT NULL,
      task_type TEXT NOT NULL DEFAULT 'foss-remediation',
      first_seen_date TEXT NOT NULL,
      last_seen_date TEXT NOT NULL,
      weight REAL NOT NULL DEFAULT 1.0,
      props_json TEXT NOT NULL DEFAULT '{}',
      PRIMARY KEY (src_id, dst_id, rel_type, task_type)
    );
    CREATE INDEX IF NOT EXISTS idx_cur_edges_fwd ON graph_edges_current (rel_type, src_id, dst_id);
    CREATE INDEX IF NOT EXISTS idx_cur_edges_rev ON graph_edges_current (rel_type, dst_id, src_id);
    CREATE INDEX IF NOT EXISTS idx_cur_edges_src_rel ON graph_edges_current (src_id, rel_type, dst_id);
    CREATE INDEX IF NOT EXISTS idx_cur_edges_dst_rel ON graph_edges_current (dst_id, rel_type, src_id);

    CREATE TABLE IF NOT EXISTS graph_edge_history (
      snapshot_date TEXT NOT NULL,
      change_type TEXT NOT NULL,
      src_id TEXT NOT NULL,
      dst_id TEXT NOT NULL,
      rel_type TEXT NOT NULL,
      task_type TEXT NOT NULL,
      props_json TEXT NOT NULL DEFAULT '{}',
      PRIMARY KEY (snapshot_date, change_type, src_id, dst_id, rel_type, task_type)
    );
    CREATE INDEX IF NOT EXISTS idx_edge_hist_date ON graph_edge_history (snapshot_date, change_type);

    CREATE TABLE IF NOT EXISTS knowledge_docs (
      doc_id TEXT PRIMARY KEY,
      doc_type TEXT NOT NULL,
      ecosystem TEXT,
      weakness_class TEXT,
      jurisdiction TEXT,
      title TEXT NOT NULL,
      content TEXT NOT NULL,
      provenance_json TEXT NOT NULL DEFAULT '{}',
      updated_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_kdocs_filter ON knowledge_docs (doc_type, ecosystem, jurisdiction);

    CREATE VIRTUAL TABLE IF NOT EXISTS knowledge_docs_fts USING fts5(
      title,
      content,
      ecosystem,
      weakness_class,
      content='knowledge_docs',
      content_rowid='rowid',
      tokenize='porter unicode61'
    );

    CREATE TRIGGER IF NOT EXISTS knowledge_docs_ai AFTER INSERT ON knowledge_docs BEGIN
      INSERT INTO knowledge_docs_fts(rowid, title, content, ecosystem, weakness_class)
      VALUES (new.rowid, new.title, new.content, COALESCE(new.ecosystem, ''), COALESCE(new.weakness_class, ''));
    END;

    CREATE TRIGGER IF NOT EXISTS knowledge_docs_ad AFTER DELETE ON knowledge_docs BEGIN
      INSERT INTO knowledge_docs_fts(knowledge_docs_fts, rowid, title, content, ecosystem, weakness_class)
      VALUES ('delete', old.rowid, old.title, old.content, COALESCE(old.ecosystem, ''), COALESCE(old.weakness_class, ''));
    END;

    CREATE TRIGGER IF NOT EXISTS knowledge_docs_au AFTER UPDATE ON knowledge_docs BEGIN
      INSERT INTO knowledge_docs_fts(knowledge_docs_fts, rowid, title, content, ecosystem, weakness_class)
      VALUES ('delete', old.rowid, old.title, old.content, COALESCE(old.ecosystem, ''), COALESCE(old.weakness_class, ''));
      INSERT INTO knowledge_docs_fts(rowid, title, content, ecosystem, weakness_class)
      VALUES (new.rowid, new.title, new.content, COALESCE(new.ecosystem, ''), COALESCE(new.weakness_class, ''));
    END;
  `);
}

function rebuildClassClosure(db) {
  db.exec('DELETE FROM ontology_class_closure;');
  db.exec(`
    WITH RECURSIVE closure(ancestor, descendant, depth) AS (
      SELECT class_id, class_id, 0 FROM ontology_classes
      UNION ALL
      SELECT c.parent_class, cl.descendant, cl.depth + 1
      FROM closure cl
      JOIN ontology_classes c ON c.class_id = cl.ancestor
      WHERE c.parent_class IS NOT NULL AND cl.depth < 16
    )
    INSERT OR IGNORE INTO ontology_class_closure (ancestor, descendant, depth)
    SELECT ancestor, descendant, MIN(depth) FROM closure GROUP BY ancestor, descendant;
  `);
}

export function upsertKnowledgeDoc(db, doc) {
  const ts = doc.updatedAt || nowIso();
  getDbStmts(db).upsertKnowledgeDoc.run(
    String(doc.docId),
    String(doc.docType || 'POLICY_CHUNK'),
    doc.ecosystem || null,
    doc.weaknessClass || null,
    doc.jurisdiction || null,
    String(doc.title || doc.docId),
    String(doc.content || ''),
    JSON.stringify(doc.provenance || {}),
    ts
  );
}

export function upsertGraphNode(db, { nodeId, nodeType, label, props = {}, updatedAt = nowIso() }) {
  getDbStmts(db).upsertGraphNode.run(String(nodeId), String(nodeType), String(label || nodeId), JSON.stringify(props || {}), updatedAt);
}

export function registerEntityAlias(db, { aliasKey, canonicalNodeId, sourceSystem, confidence = 1.0, updatedAt = nowIso() }) {
  if (!aliasKey || !canonicalNodeId) return;
  getDbStmts(db).registerEntityAlias.run(String(aliasKey), String(canonicalNodeId), String(sourceSystem || 'catalog'), Number(confidence), updatedAt);
}

export function upsertCurrentEdge(db, { srcId, dstId, relType, taskType = 'foss-remediation', snapshotDate, weight = 1.0, props = {} }) {
  const stmts = getDbStmts(db);
  const propsJson = JSON.stringify(props || {});
  const numWeight = Number(weight);
  const existing = stmts.selectEdge.get(srcId, dstId, relType, taskType);

  if (!existing) {
    stmts.insertEdge.run(srcId, dstId, relType, taskType, snapshotDate, snapshotDate, numWeight, propsJson);
    stmts.insertEdgeHistoryAdded.run(snapshotDate, srcId, dstId, relType, taskType, propsJson);
    return 'ADDED';
  }

  // Skip no-op UPDATE when identical edge already recorded for the same snapshotDate & properties
  if (existing.last_seen_date === snapshotDate && Number(existing.weight) === numWeight && existing.props_json === propsJson) {
    return 'UNCHANGED';
  }

  stmts.updateEdge.run(snapshotDate, numWeight, propsJson, srcId, dstId, relType, taskType);
  return 'UNCHANGED';
}

/**
 * Reconciles all current edges for a given (srcId, taskType) against the latest scanned edge list,
 * recording REMOVED deltas in `graph_edge_history` while keeping `graph_edges_current` lean.
 */
export function syncEdgesForSource(db, { srcId, taskType = 'foss-remediation', snapshotDate, edges = [] }) {
  const activeKeySet = new Set();
  let added = 0;
  for (const e of edges) {
    const key = `${e.srcId}::${e.dstId}::${e.relType}`;
    activeKeySet.add(key);
    const st = upsertCurrentEdge(db, { ...e, taskType, snapshotDate });
    if (st === 'ADDED') added += 1;
  }

  const prevRows = getDbStmts(db).selectEdgesForSource.all(srcId, taskType);

  let removed = 0;
  for (const row of prevRows) {
    // Never prune external SDLC pointers (Jira/PR/PolicyDoc/Waiver) during code-scan sync
    if (['TRACKED_BY', 'ADDRESSED_BY', 'WAIVED_BY', 'GOVERNED_BY'].includes(row.rel_type)) continue;
    const key = `${row.src_id}::${row.dst_id}::${row.rel_type}`;
    if (!activeKeySet.has(key)) {
      db.prepare(
        `DELETE FROM graph_edges_current WHERE src_id = ? AND dst_id = ? AND rel_type = ? AND task_type = ?`
      ).run(row.src_id, row.dst_id, row.rel_type, taskType);
      db.prepare(
        `INSERT OR REPLACE INTO graph_edge_history (snapshot_date, change_type, src_id, dst_id, rel_type, task_type, props_json)
         VALUES (?, 'REMOVED', ?, ?, ?, ?, ?)`
      ).run(snapshotDate, row.src_id, row.dst_id, row.rel_type, taskType, row.props_json || '{}');
      removed += 1;
    }
  }
  return { added, removed };
}

/**
 * Compiles a certified HK/Global ontology overlay JSON into SQLite tables + FTS5 knowledge docs.
 */
export function compileCertifiedOverlayToDb(db, overlayDoc, { snapshotDate = nowIso().slice(0, 10) } = {}) {
  if (!overlayDoc || typeof overlayDoc !== 'object') return;
  const ts = nowIso();
  const metaStmt = db.prepare(`INSERT OR REPLACE INTO ontology_meta (key, value) VALUES (?, ?)`);

  if (overlayDoc.ontologyVersion) metaStmt.run('certified_version', String(overlayDoc.ontologyVersion));
  if (overlayDoc.region) metaStmt.run('region', String(overlayDoc.region));
  if (Array.isArray(overlayDoc.activePacks)) metaStmt.run('active_packs', JSON.stringify(overlayDoc.activePacks));
  if (overlayDoc.certifiedAt) metaStmt.run('certified_at', String(overlayDoc.certifiedAt));
  if (overlayDoc.certifiedBy) metaStmt.run('certified_by', String(overlayDoc.certifiedBy));
  metaStmt.run('certified_overlay_json', JSON.stringify(overlayDoc));
  metaStmt.run('certified_overlay_sha256', sha256Text(JSON.stringify(overlayDoc)));

  // Prune stale previously-compiled overlay rows before re-populating so removed pages/prefixes/replacements never linger!
  // (`knowledge_docs_ad` trigger automatically syncs deletions into `knowledge_docs_fts`.)
  db.prepare(`DELETE FROM knowledge_docs WHERE doc_type IN ('APPROVED_ALT_LIB', 'SDLC_POLICY_CHUNK')`).run();
  db.prepare(`DELETE FROM graph_edges_current WHERE task_type = 'ontology'`).run();
  db.prepare(
    `DELETE FROM graph_nodes WHERE node_id LIKE 'policy:conf:%' OR node_id LIKE 'corp-prefix:%' OR node_id LIKE 'approved-alt:%'`
  ).run();

  // 1. Seed PolicyDoc nodes for whitelisted Confluence seed pages
  for (const seed of overlayDoc.sourcePages || []) {
    const pageNodeId = `policy:conf:${seed.pageId}`;
    upsertGraphNode(db, {
      nodeId: pageNodeId,
      nodeType: 'PolicyDoc',
      label: seed.title || `Confluence Page ${seed.pageId}`,
      props: {
        pageId: seed.pageId,
        spaceKey: seed.spaceKey || null,
        pageVersion: seed.pageVersion ?? null,
        url: seed.url || null,
        scopeDomain: seed.scopeDomain || 'SDLC',
        syncedAt: seed.fetchedAt || ts
      },
      updatedAt: ts
    });
  }

  // 2. Seed CorpParentBOM prefixes & OwnerTeam nodes
  for (const corp of overlayDoc.corporatePackagePrefixes || []) {
    const prefix = String(corp.prefix || '').trim();
    if (!prefix) continue;
    const bomNodeId = `corp-prefix:${prefix.toLowerCase()}`;
    upsertGraphNode(db, {
      nodeId: bomNodeId,
      nodeType: 'CorpParentBOM',
      label: prefix,
      props: {
        prefix,
        ownerTeam: corp.ownerTeam || 'Platform-Engineering',
        provenance: corp.provenance || null
      },
      updatedAt: ts
    });
    if (corp.ownerTeam) {
      const teamNodeId = `team:${String(corp.ownerTeam).toLowerCase()}`;
      upsertGraphNode(db, { nodeId: teamNodeId, nodeType: 'OwnerTeam', label: corp.ownerTeam, props: {}, updatedAt: ts });
      upsertCurrentEdge(db, {
        srcId: bomNodeId,
        dstId: teamNodeId,
        relType: 'OWNED_BY',
        taskType: 'ontology',
        snapshotDate,
        props: { certified: true }
      });
    }
  }

  // 3. Seed ApprovedReplacementLibrary nodes + REPLACES edges + FTS5 docs (for Track E proposals!)
  for (const rep of overlayDoc.approvedReplacements || []) {
    const depPurl = canonicalizePurl(rep.deprecatedPkg);
    const appPurl = canonicalizePurl(rep.approvedPkg);
    if (!depPurl || !appPurl) continue;
    const depNode = `comp:${depPurl}`;
    const appNode = `approved-alt:${appPurl}`;
    upsertGraphNode(db, {
      nodeId: depNode,
      nodeType: 'Component',
      label: rep.deprecatedPkg,
      props: { purl: depPurl, deprecated: true },
      updatedAt: ts
    });
    upsertGraphNode(db, {
      nodeId: appNode,
      nodeType: 'ApprovedReplacementLibrary',
      label: rep.approvedPkg,
      props: {
        purl: appPurl,
        replaces: depPurl,
        notes: rep.notes || '',
        provenance: rep.provenance || null
      },
      updatedAt: ts
    });
    upsertCurrentEdge(db, {
      srcId: appNode,
      dstId: depNode,
      relType: 'REPLACES',
      taskType: 'ontology',
      snapshotDate,
      props: { notes: rep.notes || '' }
    });
    upsertKnowledgeDoc(db, {
      docId: `approved-alt:${depPurl}->${appPurl}`,
      docType: 'APPROVED_ALT_LIB',
      ecosystem: rep.ecosystem || null,
      weaknessClass: null,
      jurisdiction: overlayDoc.region || 'HK',
      title: `Approved replacement for ${rep.deprecatedPkg}: ${rep.approvedPkg}`,
      content: `Deprecated: ${rep.deprecatedPkg} (${depPurl}). Bank-approved replacement: ${rep.approvedPkg} (${appPurl}). Notes: ${rep.notes || 'Certified bank standard.'}`,
      provenance: rep.provenance || { source: 'ontology-certified' },
      updatedAt: ts
    });
  }

  // 4. Index certified Confluence FOSS/Cyber/SDLC policy chunks into built-in FTS5
  for (const chunk of overlayDoc.policyChunks || []) {
    upsertKnowledgeDoc(db, {
      docId: chunk.docId || `policy:${chunk.pageId || 'seed'}:${sha256Text(chunk.content).slice(0, 10)}`,
      docType: 'SDLC_POLICY_CHUNK',
      ecosystem: chunk.ecosystem || null,
      weaknessClass: chunk.weaknessClass || null,
      jurisdiction: chunk.jurisdiction || overlayDoc.region || 'HK',
      title: chunk.title || 'Certified SDLC / Cyber Policy',
      content: chunk.content || '',
      provenance: chunk.provenance || {},
      updatedAt: ts
    });
  }
}

/**
 * Seeds immutable core ontology (`ontology-core.json`) + Regulatory Packs (`regulatory-packs.json`),
 * computes O(1) class transitive closure, and auto-hydrates any co-located certified ontology
 * stored in `<ontologyDir>/ontology-certified.json` alongside the mounted SQLite DB file!
 */
export function hydrateOntologyFromMountedDir(db, ontologyDir = null, { readonly = false } = {}) {
  if (readonly) return { hydrated: false, readonly: true };

  const core = loadOntologyCore();
  const packsData = loadRegulatoryPacks();
  const coreSha = sha256Text(JSON.stringify({ core, packsData }));
  const existingCoreSha = db.prepare(`SELECT value FROM ontology_meta WHERE key = 'core_sha256'`).get()?.value;
  const ts = nowIso();

  if (existingCoreSha !== coreSha) {
    db.exec('BEGIN IMMEDIATE;');
    try {
      const clsStmt = db.prepare(
        `INSERT OR REPLACE INTO ontology_classes
          (class_id, parent_class, domain, description, allowed_actions_json, forbidden_actions_json, required_guardrails_json)
         VALUES (?, ?, ?, ?, ?, ?, ?)`
      );
      for (const c of core.classes || []) {
        clsStmt.run(
          c.classId,
          c.parentClass || null,
          c.domain,
          c.description,
          JSON.stringify(c.allowedActions || []),
          JSON.stringify(c.forbiddenActions || []),
          JSON.stringify(c.requiredGuardrails || [])
        );
      }

      const relStmt = db.prepare(
        `INSERT OR REPLACE INTO ontology_relations (rel_type, src_class, dst_class, transitive, description)
         VALUES (?, ?, ?, ?, ?)`
      );
      for (const r of core.relations || []) {
        relStmt.run(r.relType, r.srcClass, r.dstClass, r.transitive ? 1 : 0, r.description);
      }

      const conStmt = db.prepare(
        `INSERT OR REPLACE INTO ontology_constraints (constraint_id, severity, control_ref, description, violation_sql)
         VALUES (?, ?, ?, ?, ?)`
      );
      for (const con of core.constraints || []) {
        conStmt.run(con.constraintId, con.severity, con.controlRef || null, con.description, con.violationSql);
      }

      rebuildClassClosure(db);

      // Seed RegulatoryControl nodes for all packs (HK-HKMA Flagship + Global packs)
      for (const pack of Object.values(packsData.packs || {})) {
        for (const ctrl of pack.controls || []) {
          upsertGraphNode(db, {
            nodeId: `ctrl:${ctrl.controlId}`,
            nodeType: 'RegulatoryControl',
            label: `${ctrl.framework} — ${ctrl.controlId}`,
            props: {
              packId: pack.packId,
              region: pack.region,
              framework: ctrl.framework,
              title: ctrl.title,
              constraints: ctrl.constraints || []
            },
            updatedAt: ts
          });
        }
      }

      // Seed CWE -> Weakness -> MITRE D3FEND Countermeasure nodes
      for (const [cweId, info] of Object.entries(core.cweToWeaknessClass || {})) {
        const cweNode = `cwe:${cweId}`;
        const d3fNode = `d3fend:${sha256Text(info.d3fend).slice(0, 12)}`;
        upsertGraphNode(db, {
          nodeId: cweNode,
          nodeType: info.weaknessClass,
          label: `${cweId} (${info.weaknessClass})`,
          props: { cweId, weaknessClass: info.weaknessClass, d3fend: info.d3fend },
          updatedAt: ts
        });
        upsertGraphNode(db, {
          nodeId: d3fNode,
          nodeType: 'Countermeasure',
          label: info.d3fend,
          props: { d3fend: info.d3fend },
          updatedAt: ts
        });
        upsertCurrentEdge(db, {
          srcId: cweNode,
          dstId: d3fNode,
          relType: 'MITIGATED_BY',
          taskType: 'ontology',
          snapshotDate: ts.slice(0, 10),
          props: { source: 'mitre-d3fend' }
        });
      }

      const metaStmt = db.prepare(`INSERT OR REPLACE INTO ontology_meta (key, value) VALUES (?, ?)`);
      metaStmt.run('core_version', core.ontologyVersion);
      metaStmt.run('core_sha256', coreSha);
      metaStmt.run('scope_domains', JSON.stringify(core.scopeDomains || ['FOSS', 'CYBER', 'SDLC']));
      metaStmt.run('default_region', packsData.defaultRegion || 'HK');
      metaStmt.run('default_active_packs', JSON.stringify(packsData.defaultActivePacks || ['GLOBAL-CORE', 'HK-HKMA']));
      db.exec('COMMIT;');
    } catch (err) {
      try {
        db.exec('ROLLBACK;');
      } catch {
        // ignore
      }
      throw err;
    }
  }

  // Auto-hydrate co-located certified ontology from `<dirname(dbPath)>/ontology/ontology-certified.json`
  let certifiedLoaded = false;
  let certifiedPath = null;
  if (ontologyDir) {
    certifiedPath = path.join(ontologyDir, 'ontology-certified.json');
    if (fs.existsSync(certifiedPath)) {
      const raw = fs.readFileSync(certifiedPath, 'utf8');
      const fileSha = sha256Text(raw);
      const loadedSha = db.prepare(`SELECT value FROM ontology_meta WHERE key = 'certified_overlay_file_sha256'`).get()?.value;
      if (loadedSha !== fileSha) {
        const parsed = JSON.parse(raw);
        if (parsed?.certified === true) {
          db.exec('BEGIN IMMEDIATE;');
          try {
            compileCertifiedOverlayToDb(db, parsed);
            db.prepare(`INSERT OR REPLACE INTO ontology_meta (key, value) VALUES ('certified_overlay_file_sha256', ?)`).run(fileSha);
            db.exec('COMMIT;');
            certifiedLoaded = true;
          } catch (err) {
            try {
              db.exec('ROLLBACK;');
            } catch {
              // ignore
            }
            throw err;
          }
        }
      } else {
        certifiedLoaded = true;
      }
    }
  }

  return {
    hydrated: true,
    coreVersion: core.ontologyVersion,
    certifiedLoaded,
    certifiedPath
  };
}

/**
 * Atomically persists a human-certified ontology overlay right alongside the mounted SQLite DB file
 * in `<ontologyDir>/ontology-certified.json` (archiving prior version in `ontology/history/`),
 * and compiles it immediately into SQLite's ontology + graph + FTS5 tables.
 */
export function persistCertifiedOntology(db, ontologyDir, draftOrDoc, { certifiedBy = 'architect', gitCommit = null } = {}) {
  if (!ontologyDir) throw new Error('ontologyDir is required to persist certified ontology alongside SQLite DB.');
  fs.mkdirSync(ontologyDir, { recursive: true });
  const historyDir = path.join(ontologyDir, 'history');
  fs.mkdirSync(historyDir, { recursive: true });

  const certifiedPath = path.join(ontologyDir, 'ontology-certified.json');
  const now = nowIso();
  const dateSlug = now.slice(0, 10);

  // Archive previous certified ontology immutably before overwriting
  let archivedPath = null;
  if (fs.existsSync(certifiedPath)) {
    try {
      const prev = JSON.parse(fs.readFileSync(certifiedPath, 'utf8'));
      const prevVer = String(prev.ontologyVersion || 'prev').replace(/[^a-zA-Z0-9._-]+/g, '_');
      archivedPath = path.join(historyDir, `ontology-${prevVer}-${dateSlug}-${Date.now()}.json`);
      atomicWriteFileSync(archivedPath, fs.readFileSync(certifiedPath, 'utf8'));
    } catch {
      // Best-effort archive
    }
  }

  const certifiedDoc = {
    ...draftOrDoc,
    certified: true,
    certifiedAt: now,
    certifiedBy,
    gitCommit: gitCommit || draftOrDoc.gitCommit || null
  };
  const bodyWithoutSha = JSON.stringify(certifiedDoc, null, 2) + '\n';
  certifiedDoc.sha256 = sha256Text(bodyWithoutSha);
  const finalJson = JSON.stringify(certifiedDoc, null, 2) + '\n';

  atomicWriteFileSync(certifiedPath, finalJson);
  const fileSha = sha256Text(finalJson);

  if (db) {
    db.exec('BEGIN IMMEDIATE;');
    try {
      compileCertifiedOverlayToDb(db, certifiedDoc, { snapshotDate: dateSlug });
      db.prepare(`INSERT OR REPLACE INTO ontology_meta (key, value) VALUES ('certified_overlay_file_sha256', ?)`).run(fileSha);
      db.exec('COMMIT;');
      _certifiedOverlayCacheByDb.delete(db);
    } catch (err) {
      try {
        db.exec('ROLLBACK;');
      } catch {
        // ignore
      }
      throw err;
    }
  }

  return {
    certified: true,
    certifiedPath,
    archivedPath,
    ontologyVersion: certifiedDoc.ontologyVersion || '1.0.0-hk',
    sha256: certifiedDoc.sha256,
    certifiedAt: now
  };
}

/**
 * Loads the active certified ontology overlay from SQLite meta or co-located `<ontologyDir>/ontology-certified.json`.
 */
export function getCertifiedOverlay(db, ontologyDir = null) {
  if (db) {
    if (_certifiedOverlayCacheByDb.has(db)) {
      const cached = _certifiedOverlayCacheByDb.get(db);
      if (cached !== undefined) return cached;
    }
    try {
      const row = getDbStmts(db).selectCertifiedOverlay.get();
      if (row?.value) {
        const parsed = JSON.parse(row.value);
        _certifiedOverlayCacheByDb.set(db, parsed);
        return parsed;
      }
      _certifiedOverlayCacheByDb.set(db, null);
    } catch {
      // fall through
    }
  }
  if (ontologyDir) {
    const p = path.join(ontologyDir, 'ontology-certified.json');
    if (fs.existsSync(p)) {
      try {
        return JSON.parse(fs.readFileSync(p, 'utf8'));
      } catch {
        return null;
      }
    }
  }
  return null;
}

/**
 * Queries the compact, schema-grounded Operational Ontology contract (~400-800 tokens)
 * for external AI agents & portals (`foss_query action: "ontology-schema"`).
 */
export function queryOntologySchema(db, ontologyDir = null) {
  const classes = db
    .prepare(
      `SELECT class_id, parent_class, domain, description, allowed_actions_json, forbidden_actions_json, required_guardrails_json
       FROM ontology_classes ORDER BY domain, class_id`
    )
    .all()
    .map((c) => ({
      classId: c.class_id,
      parentClass: c.parent_class,
      domain: c.domain,
      description: c.description,
      allowedActions: JSON.parse(c.allowed_actions_json || '[]'),
      forbiddenActions: JSON.parse(c.forbidden_actions_json || '[]'),
      requiredGuardrails: JSON.parse(c.required_guardrails_json || '[]')
    }));

  const relations = db
    .prepare(`SELECT rel_type, src_class, dst_class, transitive, description FROM ontology_relations ORDER BY rel_type`)
    .all()
    .map((r) => ({
      relType: r.rel_type,
      srcClass: r.src_class,
      dstClass: r.dst_class,
      transitive: Boolean(r.transitive),
      description: r.description
    }));

  const metaRows = db.prepare(`SELECT key, value FROM ontology_meta`).all();
  const meta = Object.fromEntries(metaRows.map((m) => [m.key, m.value]));
  const certified = getCertifiedOverlay(db, ontologyDir);

  return {
    coreVersion: meta.core_version || '1.0.0',
    certifiedVersion: meta.certified_version || null,
    region: meta.region || meta.default_region || 'HK',
    scopeDomains: JSON.parse(meta.scope_domains || '["FOSS","CYBER","SDLC"]'),
    activePacks: JSON.parse(meta.active_packs || meta.default_active_packs || '["GLOBAL-CORE","HK-HKMA"]'),
    ontologyDir: ontologyDir || null,
    certifiedOverlayLoaded: Boolean(certified?.certified),
    classCount: classes.length,
    relationCount: relations.length,
    classes,
    relations,
    certifiedSummary: certified
      ? {
          slaRules: (certified.slaMatrix || []).length,
          approvedReplacements: (certified.approvedReplacements || []).length,
          corporatePackagePrefixes: (certified.corporatePackagePrefixes || []).map((p) => p.prefix),
          sourcePages: (certified.sourcePages || []).map((s) => ({ pageId: s.pageId, spaceKey: s.spaceKey, pageVersion: s.pageVersion }))
        }
      : null
  };
}

/**
 * Executes Closed-World SHACL-Lite Ontology Compliance Constraints (`ONT-C01`..`ONT-C06`)
 * parameterized by the active HK / global jurisdiction SLA policy.
 */
export function validateOntologyConstraints(db, { snapshotDate = null, jurisdiction = 'HK-HKMA', ontologyDir = null } = {}) {
  const effectiveDate =
    snapshotDate ||
    db.prepare(`SELECT MAX(snapshot_date) AS d FROM app_snapshots`).get()?.d ||
    nowIso().slice(0, 10);

  const packsData = loadRegulatoryPacks();
  const certified = getCertifiedOverlay(db, ontologyDir);
  const pack = packsData.packs?.[jurisdiction] || packsData.packs?.['HK-HKMA'] || packsData.packs?.['GLOBAL-CORE'];

  // Resolve active CRITICAL SLA days per asset tier: certified Confluence SLA > jurisdiction pack > global default
  let criticalSlaTier1Days = pack?.slaDefaults?.CRITICAL ?? 14;
  let criticalSlaTier2Days = pack?.slaDefaults?.CRITICAL_TIER2 ?? Math.max(criticalSlaTier1Days * 2, 14);
  let criticalSlaTier3Days = pack?.slaDefaults?.CRITICAL_TIER3 ?? Math.max(criticalSlaTier1Days * 4, 30);
  if (certified?.slaMatrix?.length) {
    const critRules = certified.slaMatrix.filter((s) => String(s.severity || '').toUpperCase() === 'CRITICAL' && Number(s.maxDays) > 0);
    const t1Rules = critRules.filter((r) => Number(r.tier) === 1 || r.tier == null);
    const t2Rules = critRules.filter((r) => Number(r.tier) === 2);
    const t3Rules = critRules.filter((r) => Number(r.tier) === 3);
    if (t1Rules.length > 0) criticalSlaTier1Days = Math.min(...t1Rules.map((r) => Number(r.maxDays)));
    if (t2Rules.length > 0) criticalSlaTier2Days = Math.min(...t2Rules.map((r) => Number(r.maxDays)));
    else if (t1Rules.length > 0) criticalSlaTier2Days = Math.max(criticalSlaTier1Days * 2, 14);
    if (t3Rules.length > 0) criticalSlaTier3Days = Math.min(...t3Rules.map((r) => Number(r.maxDays)));
    else if (t1Rules.length > 0) criticalSlaTier3Days = Math.max(criticalSlaTier1Days * 4, 30);
  }
  const criticalSlaDays = criticalSlaTier1Days;

  const constraints = db.prepare(`SELECT * FROM ontology_constraints ORDER BY constraint_id`).all();
  const results = [];
  let totalErrors = 0;
  let totalWarnings = 0;

  for (const c of constraints) {
    const sql = String(c.violation_sql || '');
    const bindParams = {};
    if (sql.includes(':snapshotDate')) bindParams[':snapshotDate'] = effectiveDate;
    if (sql.includes(':criticalSlaDays')) bindParams[':criticalSlaDays'] = criticalSlaDays;
    if (sql.includes(':criticalSlaTier1Days')) bindParams[':criticalSlaTier1Days'] = criticalSlaTier1Days;
    if (sql.includes(':criticalSlaTier2Days')) bindParams[':criticalSlaTier2Days'] = criticalSlaTier2Days;
    if (sql.includes(':criticalSlaTier3Days')) bindParams[':criticalSlaTier3Days'] = criticalSlaTier3Days;

    let violations = [];
    try {
      violations = db.prepare(sql).all(bindParams);
    } catch (err) {
      violations = [{ app_id: 'system', entity_id: c.constraint_id, reason: `Constraint SQL error: ${err.message}` }];
    }

    if (violations.length > 0) {
      if (c.severity === 'ERROR') totalErrors += violations.length;
      else totalWarnings += violations.length;
    }

    results.push({
      constraintId: c.constraint_id,
      severity: c.severity,
      controlRef: c.control_ref,
      description: c.description,
      passed: violations.length === 0,
      violationCount: violations.length,
      violations: violations.slice(0, 50)
    });
  }

  return {
    snapshotDate: effectiveDate,
    jurisdiction: pack?.packId || jurisdiction,
    criticalSlaDays,
    compliant: totalErrors === 0,
    totalErrors,
    totalWarnings,
    constraints: results
  };
}

/**
 * Hard-bounded Multi-hop Parent-BOM Leverage Query (iterative indexed BFS over `graph_edges_current`).
 * Enforces strict maxDepth & maxVisitedNodes ceilings to eliminate exponential diamond-path blowup!
 */
export function queryBomLeverage(db, { limit = 20, maxDepth = undefined, maxVisitedNodes = undefined } = {}) {
  const bounds = resolveGraphBounds('dependency-graph', {
    ...(maxDepth != null ? { maxDepth } : {}),
    ...(maxVisitedNodes != null ? { maxVisitedNodes } : {})
  });
  const seedEdges = db
    .prepare(
      `SELECT src_id, dst_id FROM graph_edges_current
       WHERE rel_type IN ('INHERITS_PARENT', 'IMPORTS_BOM')`
    )
    .all();

  if (seedEdges.length === 0) {
    return { answerability: 'INSUFFICIENT_DATA', count: 0, leverageRanking: [], traversalBounds: { ...bounds, truncated: false } };
  }

  // Adjacency: parent/BOM node -> direct consumer nodes
  const childrenByParent = new Map();
  const rootBoms = new Set();
  for (const e of seedEdges) {
    rootBoms.add(e.dst_id);
    if (!childrenByParent.has(e.dst_id)) childrenByParent.set(e.dst_id, []);
    childrenByParent.get(e.dst_id).push(e.src_id);
  }

  let truncated = false;
  const bomDownstream = new Map(); // root_bom -> { apps: Set, maxDepth }
  for (const rootBom of rootBoms) {
    const visited = new Set([rootBom]);
    const apps = new Set();
    let maxSeenDepth = 0;
    const queue = [{ id: rootBom, depth: 0 }];
    let head = 0;
    while (head < queue.length) {
      const cur = queue[head++];
      const kids = childrenByParent.get(cur.id) || [];
      if (cur.depth >= bounds.maxDepth) {
        if (kids.length > 0) truncated = true;
        continue;
      }
      for (const childId of kids) {
        if (visited.has(childId)) continue;
        if (visited.size >= bounds.maxVisitedNodes) {
          truncated = true;
          break;
        }
        visited.add(childId);
        apps.add(childId);
        const nd = cur.depth + 1;
        if (nd > maxSeenDepth) maxSeenDepth = nd;
        queue.push({ id: childId, depth: nd });
      }
      if (visited.size >= bounds.maxVisitedNodes) break;
    }
    if (apps.size > 0) bomDownstream.set(rootBom, { apps, maxSeenDepth });
  }

  const nodeMetaStmt = db.prepare(`SELECT label, node_type FROM graph_nodes WHERE node_id = ?`);
  const findingStmt = db.prepare(
    `SELECT dst_id, json_extract(props_json, '$.cleared') AS cleared, json_extract(props_json, '$.severity') AS severity
     FROM graph_edges_current
     WHERE src_id = ? AND rel_type = 'HAS_FINDING'`
  );

  const ranking = [];
  for (const [rootBom, info] of bomDownstream.entries()) {
    const bn = nodeMetaStmt.get(rootBom);
    const openIds = new Set();
    const critIds = new Set();
    const highIds = new Set();
    for (const appNode of info.apps) {
      for (const f of findingStmt.all(appNode)) {
        if (Number(f.cleared) === 0) {
          openIds.add(f.dst_id);
          if (f.severity === 'CRITICAL') critIds.add(f.dst_id);
          if (f.severity === 'HIGH') highIds.add(f.dst_id);
        }
      }
    }
    ranking.push({
      bomNodeId: rootBom,
      bomLabel: bn?.label || rootBom,
      bomType: bn?.node_type || 'ManagedParentBOM',
      impactedApps: info.apps.size,
      maxHopDepth: info.maxSeenDepth,
      openFindings: openIds.size,
      openCritical: critIds.size,
      openHigh: highIds.size
    });
  }

  ranking.sort(
    (a, b) => b.openCritical - a.openCritical || b.openFindings - a.openFindings || b.impactedApps - a.impactedApps
  );
  const sliced = ranking.slice(0, Math.max(1, Number(limit) || 20));

  return {
    answerability: sliced.length > 0 ? 'ANSWERABLE' : 'INSUFFICIENT_DATA',
    count: sliced.length,
    traversalBounds: { maxDepth: bounds.maxDepth, maxVisitedNodes: bounds.maxVisitedNodes, truncated },
    leverageRanking: sliced
  };
}

/**
 * Hard-bounded Multi-hop Blast Radius Graph Query (iterative indexed reverse BFS from a CVE or package
 * up through transitive dependencies & Parent BOMs to every affected Application).
 * Guarantees O(min(V, maxVisitedNodes)) runtime and prevents exponential path/memory bloat!
 */
export function queryBlastGraph(db, { findingId = null, packageKey = null, maxDepth = undefined, maxVisitedNodes = undefined } = {}) {
  const bounds = resolveGraphBounds('dependency-graph', {
    ...(maxDepth != null ? { maxDepth } : {}),
    ...(maxVisitedNodes != null ? { maxVisitedNodes } : {})
  });
  const seeds = [];
  if (findingId) {
    const clean = String(findingId).trim().toUpperCase();
    const rows = db
      .prepare(
        `SELECT DISTINCT node_id FROM graph_nodes
         WHERE node_type IN ('VulnerabilityFinding','SecretFinding','SastFinding','Finding')
           AND (UPPER(label) = ? OR UPPER(json_extract(props_json, '$.findingId')) = ?)`
      )
      .all(clean, clean);
    for (const r of rows) seeds.push(r.node_id);
  }
  if (packageKey) {
    const cleanPkg = String(packageKey).trim().toLowerCase();
    const rows = db
      .prepare(
        `SELECT DISTINCT node_id FROM graph_nodes
         WHERE node_type IN ('Component','DirectDependency','TransitiveDependency','ManagedParentBOM','OSSParentBOM','CorpParentBOM')
           AND (LOWER(label) LIKE ? OR LOWER(node_id) LIKE ?)`
      )
      .all(`%${cleanPkg}%`, `%${cleanPkg}%`);
    for (const r of rows) seeds.push(r.node_id);
  }

  if (seeds.length === 0) {
    return {
      answerability: 'INSUFFICIENT_DATA',
      findingId,
      packageKey,
      affectedApps: [],
      paths: [],
      traversalBounds: { maxDepth: bounds.maxDepth, maxVisitedNodes: bounds.maxVisitedNodes, visitedCount: 0, truncated: false }
    };
  }

  const incomingStmt = db.prepare(
    `SELECT src_id, rel_type FROM graph_edges_current
     WHERE dst_id = ?
       AND rel_type IN ('HAS_FINDING','AFFECTS','DEPENDS_DIRECT','DEPENDS_TRANSITIVE','INHERITS_PARENT','IMPORTS_BOM')
     LIMIT ?`
  );
  const appMetaStmt = db.prepare(
    `SELECT n.node_id, n.label, n.node_type,
            json_extract(n.props_json, '$.region') AS region,
            json_extract(n.props_json, '$.tier') AS tier,
            json_extract(n.props_json, '$.orgUnit') AS org_unit
     FROM graph_nodes n
     JOIN ontology_class_closure cl ON cl.descendant = n.node_type AND cl.ancestor = 'Application'
     WHERE n.node_id = ?`
  );

  const visited = new Set();
  const queue = [];
  let truncated = false;
  for (const s of seeds) {
    if (visited.has(s)) continue;
    if (visited.size >= bounds.maxVisitedNodes) {
      truncated = true;
      break;
    }
    visited.add(s);
    queue.push({ id: s, depth: 0, path: [s], relChain: '' });
  }

  const appsById = new Map();
  let head = 0;
  while (head < queue.length) {
    const cur = queue[head++];
    const appMeta = appMetaStmt.get(cur.id);
    if (appMeta && !appsById.has(cur.id)) {
      appsById.set(cur.id, {
        appNodeId: appMeta.node_id,
        applicationId: appMeta.node_id.replace(/^app:/, ''),
        appLabel: appMeta.label,
        appClass: appMeta.node_type,
        region: appMeta.region || 'HK',
        tier: appMeta.tier ?? 2,
        orgUnit: appMeta.org_unit || null,
        hopDepth: cur.depth,
        relationChain: cur.relChain,
        nodePath: cur.path
      });
    }
    if (cur.depth >= bounds.maxDepth) {
      if (!truncated && incomingStmt.all(cur.id, 1).length > 0) truncated = true;
      continue;
    }
    // Depth 0 (direct 1-hop fleet apps for a CVE/BOM) may fan out up to maxVisitedNodes (strictly bounded!);
    // deeper transitive hops (depth >= 1) clamp strictly to maxBranchesPerNode to prevent exponential B^D blowup.
    const branchLimit = cur.depth === 0 ? bounds.maxVisitedNodes : bounds.maxBranchesPerNode;
    const incoming = incomingStmt.all(cur.id, branchLimit);
    if (incoming.length >= branchLimit) truncated = true;
    for (const edge of incoming) {
      if (visited.has(edge.src_id)) continue;
      if (visited.size >= bounds.maxVisitedNodes) {
        truncated = true;
        break;
      }
      visited.add(edge.src_id);
      queue.push({
        id: edge.src_id,
        depth: cur.depth + 1,
        path: [...cur.path, edge.src_id],
        relChain: cur.relChain ? `${edge.rel_type} -> ${cur.relChain}` : edge.rel_type
      });
    }
    if (visited.size >= bounds.maxVisitedNodes) break;
  }

  const affectedApps = Array.from(appsById.values()).sort(
    (a, b) => (a.tier ?? 9) - (b.tier ?? 9) || a.hopDepth - b.hopDepth || String(a.appLabel || '').localeCompare(String(b.appLabel || ''))
  );

  return {
    answerability: affectedApps.length > 0 ? 'ANSWERABLE' : 'INSUFFICIENT_DATA',
    findingId,
    packageKey,
    seedCount: seeds.length,
    affectedAppCount: affectedApps.length,
    traversalBounds: {
      maxDepth: bounds.maxDepth,
      maxVisitedNodes: bounds.maxVisitedNodes,
      visitedCount: visited.size,
      truncated
    },
    affectedApps
  };
}

/**
 * Cross-Skill "Toxic Combination" Attack-Path Query:
 * Finds applications simultaneously carrying open CRITICAL/HIGH FOSS vulnerabilities AND exposed secrets
 * (or Tier-1 CriticalOperationAsset with failing build + open CRITICAL findings).
 */
export function queryToxicCombos(db, { snapshotDate = null } = {}) {
  const effectiveDate =
    snapshotDate ||
    db.prepare(`SELECT MAX(snapshot_date) AS d FROM app_snapshots`).get()?.d ||
    nowIso().slice(0, 10);

  const rows = db
    .prepare(
      `SELECT
         a.application_id,
         a.app_name,
         a.org_unit,
         a.owner_team,
         COALESCE(json_extract(gn.props_json, '$.region'), 'HK') AS region,
         COALESCE(json_extract(gn.props_json, '$.tier'), 2) AS tier,
         COALESCE(gn.node_type, 'Application') AS asset_class,
         SUM(CASE WHEN f.task_type = 'foss-remediation' AND f.cleared = 0 AND f.severity IN ('CRITICAL','HIGH') THEN 1 ELSE 0 END) AS open_high_cves,
         SUM(CASE WHEN f.task_type = 'secret-hygiene' AND f.cleared = 0 THEN 1 ELSE 0 END) AS open_secrets,
         MAX(CASE WHEN f.kev = 1 AND f.cleared = 0 THEN 1 ELSE 0 END) AS has_kev,
         MIN(CASE WHEN s.task_type = 'foss-remediation' THEN s.build_verified ELSE 1 END) AS build_verified
       FROM applications a
       JOIN findings f ON f.application_id = a.application_id AND f.snapshot_date = ?
       LEFT JOIN app_snapshots s ON s.application_id = a.application_id AND s.snapshot_date = f.snapshot_date AND s.task_type = f.task_type
       LEFT JOIN graph_nodes gn ON gn.node_id = ('app:' || a.application_id)
       GROUP BY a.application_id
       HAVING (open_high_cves > 0 AND open_secrets > 0)
           OR (tier = 1 AND open_high_cves > 0 AND build_verified = 0)
           OR (has_kev = 1 AND open_secrets > 0)
       ORDER BY tier ASC, (open_high_cves + open_secrets * 2) DESC`
    )
    .all(effectiveDate);

  return {
    snapshotDate: effectiveDate,
    answerability: rows.length > 0 ? 'ANSWERABLE' : 'NO_TOXIC_COMBOS',
    count: rows.length,
    toxicCombos: rows.map((r) => {
      const reasons = [];
      if (r.open_high_cves > 0 && r.open_secrets > 0) {
        reasons.push(`COMPOUND_MULTI_SKILL: ${r.open_high_cves} open HIGH/CRITICAL CVE(s) + ${r.open_secrets} exposed secret(s)`);
      }
      if (r.tier === 1 && r.open_high_cves > 0 && r.build_verified === 0) {
        reasons.push('TIER1_UNVERIFIED_BUILD: CriticalOperationAsset (HKMA OR-2) has unverified build with open HIGH/CRITICAL CVEs');
      }
      if (r.has_kev === 1 && r.open_secrets > 0) {
        reasons.push('KEV_PLUS_SECRET: Known Exploited Vulnerability co-located with hardcoded credential');
      }
      return {
        applicationId: r.application_id,
        appName: r.app_name,
        assetClass: r.asset_class,
        region: r.region,
        tier: r.tier,
        orgUnit: r.org_unit,
        ownerTeam: r.owner_team,
        openHighOrCriticalCves: r.open_high_cves,
        openSecrets: r.open_secrets,
        hasKev: Boolean(r.has_kev),
        buildVerified: Boolean(r.build_verified),
        priority: r.tier === 1 || (r.open_high_cves > 0 && r.open_secrets > 0) ? 'P0_EMERGENCY' : 'P1_URGENT',
        reasons
      };
    })
  };
}

/**
 * Regulator-to-Evidence Compliance Posture Matrix (`HK-HKMA` flagship default or any global pack:
 * `GLOBAL-CORE`, `PCI-DSS-4`, `EU-DORA`, `UK-PRA-FCA`, `US-FFIEC-NYDFS-SOX`, `SG-MAS-TRM`, `AU-APRA-CPS234`, `CH-FINMA`).
 */
export function queryRegulatoryPosture(db, { jurisdiction = 'HK-HKMA', snapshotDate = null, ontologyDir = null } = {}) {
  const packsData = loadRegulatoryPacks();
  const packIds =
    String(jurisdiction).toUpperCase() === 'ALL'
      ? Object.keys(packsData.packs)
      : Array.from(new Set(['GLOBAL-CORE', jurisdiction])).filter((id) => Boolean(packsData.packs[id]));

  const validation = validateOntologyConstraints(db, {
    snapshotDate,
    jurisdiction: packsData.packs[jurisdiction] ? jurisdiction : 'HK-HKMA',
    ontologyDir
  });
  const constraintById = new Map(validation.constraints.map((c) => [c.constraintId, c]));

  const packs = packIds.map((pid) => {
    const p = packsData.packs[pid];
    const controls = (p.controls || []).map((ctrl) => {
      const checks = (ctrl.constraints || []).map((cid) => constraintById.get(cid)).filter(Boolean);
      const failedCount = checks.reduce((acc, c) => acc + (c.passed ? 0 : c.violationCount), 0);
      return {
        controlId: ctrl.controlId,
        framework: ctrl.framework,
        title: ctrl.title,
        status: failedCount === 0 ? 'COMPLIANT' : 'GAP_DETECTED',
        violationCount: failedCount,
        constraintsChecked: ctrl.constraints || []
      };
    });
    return {
      packId: p.packId,
      name: p.name,
      region: p.region,
      slaDefaults: p.slaDefaults,
      compliantControls: controls.filter((c) => c.status === 'COMPLIANT').length,
      totalControls: controls.length,
      controls
    };
  });

  return {
    snapshotDate: validation.snapshotDate,
    requestedJurisdiction: jurisdiction,
    overallCompliant: validation.compliant,
    totalErrors: validation.totalErrors,
    totalWarnings: validation.totalWarnings,
    packs
  };
}

/**
 * Sanitizes an arbitrary query string for safe SQLite FTS5 BM25 matching
 * (handles CVE-2022-1471 hyphens, Maven group:artifact colons, and special punctuation cleanly).
 */
export function buildSafeFtsQuery(rawQuery) {
  const tokens = String(rawQuery || '')
    .trim()
    .split(/\s+/)
    .map((t) => t.replace(/["'*^()]/g, '').trim())
    .filter((t) => t.length >= 2);
  if (tokens.length === 0) return null;
  // Quote every token so hyphens (CVE-2022-1471) or colons (org.yaml:snakeyaml) never trigger FTS5 NOT/column errors
  return tokens.map((t) => `"${t}"`).join(' OR ');
}

/**
 * Instant built-in SQLite FTS5 (BM25) search across certified SDLC/Cyber policy chunks,
 * approved Track E replacement libraries, verified playbooks, and build error signatures.
 */
export function searchKnowledgeIndex(db, { query, docType = null, ecosystem = null, jurisdiction = null, limit = 10 } = {}) {
  const ftsExpr = buildSafeFtsQuery(query);
  if (!ftsExpr) {
    return { query, answerability: 'INSUFFICIENT_DATA', count: 0, results: [] };
  }

  let sql = `
    SELECT
      d.doc_id,
      d.doc_type,
      d.ecosystem,
      d.weakness_class,
      d.jurisdiction,
      d.title,
      d.content,
      d.provenance_json,
      d.updated_at,
      bm25(knowledge_docs_fts) AS bm25_score
    FROM knowledge_docs_fts
    JOIN knowledge_docs d ON d.rowid = knowledge_docs_fts.rowid
    WHERE knowledge_docs_fts MATCH ?
  `;
  const params = [ftsExpr];
  if (docType) {
    sql += ` AND d.doc_type = ?`;
    params.push(docType);
  }
  if (ecosystem) {
    sql += ` AND (d.ecosystem = ? OR d.ecosystem IS NULL)`;
    params.push(ecosystem);
  }
  if (jurisdiction) {
    sql += ` AND (d.jurisdiction = ? OR d.jurisdiction IS NULL)`;
    params.push(jurisdiction);
  }
  sql += ` ORDER BY bm25_score ASC LIMIT ?`;
  params.push(Number(limit));

  const rows = db.prepare(sql).all(...params);
  return {
    query,
    ftsExpr,
    answerability: rows.length > 0 ? 'ANSWERABLE' : 'INSUFFICIENT_DATA',
    count: rows.length,
    results: rows.map((r) => ({
      docId: r.doc_id,
      docType: r.doc_type,
      ecosystem: r.ecosystem,
      weaknessClass: r.weakness_class,
      jurisdiction: r.jurisdiction,
      title: r.title,
      content: r.content,
      provenance: JSON.parse(r.provenance_json || '{}'),
      bm25Score: r.bm25_score,
      updatedAt: r.updated_at
    }))
  };
}
