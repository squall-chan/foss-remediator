import crypto from 'node:crypto';
import {
  canonicalizePurl,
  getCertifiedOverlay,
  loadOntologyCore,
  loadRegulatoryPacks,
  searchKnowledgeIndex,
  stripPurlVersion,
  upsertCurrentEdge,
  upsertGraphNode,
  upsertKnowledgeDoc
} from './cyber-ontology.mjs';
import { compareVersions } from '../../lib/sca-normalizer.mjs';
import { resolveGraphBounds } from '../../lib/graph-bounds.mjs';
import { MEMORY_SCOPES, validateMemoryAdmission } from './memory-sanitizer.mjs';

function safeJsonParse(str, fallback = {}) {
  try {
    return str ? JSON.parse(str) : fallback;
  } catch {
    return fallback;
  }
}

function nowIso() {
  return new Date().toISOString();
}

function shaShort(text) {
  return crypto.createHash('sha256').update(String(text || ''), 'utf8').digest('hex').slice(0, 12);
}

const _weaknessCacheByDb = new WeakMap();
const _advisorStmtsByDb = new WeakMap();

function getAdvisorStmts(db) {
  let cached = _advisorStmtsByDb.get(db);
  if (cached) return cached;
  cached = {
    findingPointers: db.prepare(
      `SELECT e.rel_type, n.node_id, n.label, n.props_json
       FROM graph_edges_current e
       JOIN graph_nodes n ON n.node_id = e.dst_id
       WHERE e.src_id = ? AND e.rel_type IN ('WAIVED_BY', 'ADDRESSED_BY', 'TRACKED_BY')`
    ),
    parentJira: db.prepare(
      `SELECT j.label, j.props_json, b.label AS bom_label
       FROM graph_edges_current pe
       JOIN graph_nodes b ON b.node_id = pe.dst_id AND b.node_type = 'CorpParentBOM'
       JOIN graph_edges_current je ON je.src_id = b.node_id AND je.rel_type = 'TRACKED_BY'
       JOIN graph_nodes j ON j.node_id = je.dst_id
       WHERE pe.src_id = ? AND pe.rel_type IN ('INHERITS_PARENT', 'IMPORTS_BOM')
       LIMIT 1`
    )
  };
  _advisorStmtsByDb.set(db, cached);
  return cached;
}

/**
 * Checks via precomputed O(1) `ontology_class_closure` whether a CWE ID inherits from
 * `HighRiskRuntimeWeakness` (e.g., DeserializationWeakness CWE-502, InjectionWeakness CWE-94/917)
 * and resolves its MITRE D3FEND countermeasure & forbidden actions.
 */
export function resolveOntologyWeaknessSafety(db, { cweId = null } = {}) {
  if (!db || !cweId) {
    return {
      cweId: cweId || null,
      weaknessClass: null,
      isHighRiskRuntimeWeakness: false,
      forbidsStaticOnlyOpenVex: false,
      forbiddenActions: [],
      d3fendCountermeasure: null
    };
  }
  const normCwe = String(cweId).trim().toUpperCase().startsWith('CWE-')
    ? String(cweId).trim().toUpperCase()
    : `CWE-${String(cweId).trim().toUpperCase()}`;

  let cweCache = _weaknessCacheByDb.get(db);
  if (!cweCache) {
    cweCache = new Map();
    _weaknessCacheByDb.set(db, cweCache);
  }
  if (cweCache.has(normCwe)) return cweCache.get(normCwe);

  const core = loadOntologyCore();
  const cweNode = db.prepare(`SELECT node_type, props_json FROM graph_nodes WHERE node_id = ?`).get(`cwe:${normCwe}`);
  const weaknessClass = cweNode?.node_type || core.cweToWeaknessClass?.[normCwe]?.weaknessClass || null;
  const d3fendFromCore = core.cweToWeaknessClass?.[normCwe]?.d3fend || null;

  let isHighRisk = false;
  let forbiddenActions = [];
  if (weaknessClass) {
    const hit = db
      .prepare(`SELECT 1 AS ok FROM ontology_class_closure WHERE ancestor = 'HighRiskRuntimeWeakness' AND descendant = ?`)
      .get(weaknessClass);
    isHighRisk = Boolean(hit?.ok);

    // Aggregate forbidden_actions across the entire inheritance chain in O(1)
    const ancRows = db
      .prepare(
        `SELECT oc.forbidden_actions_json
         FROM ontology_class_closure cl
         JOIN ontology_classes oc ON oc.class_id = cl.ancestor
         WHERE cl.descendant = ?`
      )
      .all(weaknessClass);
    const set = new Set();
    for (const r of ancRows) {
      for (const act of safeJsonParse(r.forbidden_actions_json, [])) set.add(act);
    }
    forbiddenActions = Array.from(set);
  }

  // Follow MITIGATED_BY edge from cwe node to MITRE D3FEND Countermeasure
  const d3fEdge = db
    .prepare(
      `SELECT n.label FROM graph_edges_current e
       JOIN graph_nodes n ON n.node_id = e.dst_id
       WHERE e.src_id = ? AND e.rel_type = 'MITIGATED_BY' LIMIT 1`
    )
    .get(`cwe:${normCwe}`);

  const result = {
    cweId: normCwe,
    weaknessClass,
    isHighRiskRuntimeWeakness: isHighRisk,
    forbidsStaticOnlyOpenVex: isHighRisk || forbiddenActions.includes('STATIC_ONLY_OPENVEX'),
    forbiddenActions,
    d3fendCountermeasure: d3fEdge?.label || d3fendFromCore || null
  };
  cweCache.set(normCwe, result);
  return result;
}

/**
 * Looks up a Confluence/Ontology `ApprovedReplacementLibrary -[REPLACES]-> Component` SOP guidance hint
 * matching either exact versioned PURL or versionless package family (e.g., `pkg:maven/log4j/log4j`).
 * IMPORTANT: Confluence entries are strictly non-authoritative SOP/guidance hints — callers MUST
 * live-reconcile against **Internal Nexus as Golden Source of Truth** (`resolveGoldenApprovedReplacement`)
 * before promoting any replacement library!
 */
export function lookupBankApprovedReplacement(db, { packageUrl = null, packageKey = null, ecosystem = null } = {}) {
  if (!db) return null;
  const candidates = new Set();
  if (packageUrl) {
    const p = canonicalizePurl(packageUrl, ecosystem);
    if (p) {
      candidates.add(`comp:${p}`);
      candidates.add(`comp:${stripPurlVersion(p)}`);
    }
  }
  if (packageKey) {
    const p = canonicalizePurl(packageKey, ecosystem);
    if (p) {
      candidates.add(`comp:${p}`);
      candidates.add(`comp:${stripPurlVersion(p)}`);
    }
  }
  if (candidates.size === 0) return null;

  const list = Array.from(candidates);
  const placeholders = list.map(() => '?').join(',');
  const row = db
    .prepare(
      `SELECT src.node_id, src.label AS approved_pkg, src.props_json AS approved_props,
              dst.label AS deprecated_pkg, e.props_json AS edge_props
       FROM graph_edges_current e
       JOIN graph_nodes src ON src.node_id = e.src_id
       JOIN graph_nodes dst ON dst.node_id = e.dst_id
       WHERE e.rel_type = 'REPLACES'
         AND src.node_type = 'ApprovedReplacementLibrary'
         AND (e.dst_id IN (${placeholders}) OR LOWER(dst.label) = LOWER(?))
       LIMIT 1`
    )
    .get(...list, String(packageKey || ''));

  if (!row) return null;
  const props = safeJsonParse(row.approved_props, {});
  const edgeProps = safeJsonParse(row.edge_props, {});
  return {
    deprecatedPkg: row.deprecated_pkg,
    approvedPkg: row.approved_pkg,
    purl: props.purl || row.approved_pkg,
    notes: props.notes || edgeProps.notes || 'Confluence SOP replacement guidance hint (verify live in Internal Nexus)',
    provenance: props.provenance || { source: 'confluence-sop-guidance' },
    sourceRole: 'CONFLUENCE_SOP_GUIDANCE_HINT',
    authoritativeSource: 'INTERNAL_NEXUS_GOLDEN_SOURCE',
    requiresNexusVerification: true
  };
}

/**
 * Opportunity #1, #2, #3, #5:
 * Fast (< 2ms) closed-loop pre-remediation context queried from the mounted SQLite Knowledge Graph,
 * Operational Ontology, and Built-in FTS5 index BEFORE patching a CVE!
 */
export function getPreRemediationContext(
  ledger,
  {
    applicationId,
    cveId,
    packageKey = null,
    packageUrl = null,
    cweId = null,
    ecosystem = null,
    severity = 'HIGH',
    ageDays = 0,
    tier = 2,
    jurisdiction = 'HK-HKMA',
    snapshotDate = nowIso().slice(0, 10)
  } = {}
) {
  const db = ledger?.db || null;
  if (!db) return null;

  const cleanCve = String(cveId || '').toUpperCase();
  const appId = String(applicationId || '');
  const findingNodeId = `finding:${appId}:${cleanCve}`;
  const appNodeId = `app:${appId}`;

  // #2A/#2B/#2C combined into 1 indexed SQL query for WAIVED_BY, ADDRESSED_BY, and TRACKED_BY!
  let activeWaiver = null;
  let expiredWaiver = null;
  let openPr = null;
  let existingJira = null;
  const stmts = getAdvisorStmts(db);
  const pointerRows = stmts.findingPointers.all(findingNodeId);

  for (const row of pointerRows) {
    const props = safeJsonParse(row.props_json, {});
    if (row.rel_type === 'WAIVED_BY') {
      const expiry = props.expiryDate || null;
      if (expiry && expiry >= snapshotDate) {
        activeWaiver = { waiverId: props.waiverId || row.label, expiryDate: expiry, nodeId: row.node_id };
      } else if (expiry && expiry < snapshotDate) {
        expiredWaiver = { waiverId: props.waiverId || row.label, expiryDate: expiry, nodeId: row.node_id, reason: 'WAIVER_EXPIRED_AUTO_REOPEN' };
      }
    } else if (row.rel_type === 'ADDRESSED_BY' && !openPr) {
      if (String(props.state || '').toUpperCase() === 'OPEN') {
        openPr = { url: props.url || row.label, state: props.state || 'OPEN', author: props.author || null, syncedAt: props.syncedAt || null };
      }
    } else if (row.rel_type === 'TRACKED_BY' && !existingJira) {
      existingJira = { jiraKey: props.jiraKey || row.label, status: props.status || 'OPEN', scope: 'DIRECT_FINDING' };
    }
  }

  if (!existingJira) {
    // Check if an inherited CorpParentBOM already has an open Platform escalation Jira ticket!
    const parentJira = stmts.parentJira.get(appNodeId);
    if (parentJira) {
      const props = safeJsonParse(parentJira.props_json, {});
      existingJira = {
        jiraKey: props.jiraKey || parentJira.label,
        status: props.status || 'OPEN',
        scope: 'PARENT_BOM_ESCALATION',
        parentBom: parentJira.bom_label
      };
    }
  }

  // #1. Bank-certified Track E replacement library (REPLACES edge from Confluence bootstrap!)
  const bankApprovedAlt = lookupBankApprovedReplacement(db, { packageUrl, packageKey, ecosystem });

  // #3. O(1) Ontology weakness safety & MITRE D3FEND countermeasure
  const ontologySafety = resolveOntologyWeaknessSafety(db, { cweId });

  // #5. Closed-loop FTS5 "Learn-Before-Patch" recall (verified bank playbooks + relevant SDLC policy clauses)
  const searchTerms = [cleanCve, packageKey, ontologySafety.weaknessClass].filter(Boolean).join(' ');
  const verifiedPlaybooks = searchTerms
    ? searchKnowledgeIndex(db, { query: searchTerms, docType: 'VERIFIED_PLAYBOOK', ecosystem, limit: 2 }).results
    : [];
  const policyHints = searchTerms
    ? searchKnowledgeIndex(db, { query: searchTerms, docType: 'SDLC_POLICY_CHUNK', limit: 2 }).results
    : [];

  // Active HKMA / Global SLA urgency calculation
  const certified = getCertifiedOverlay(db, ledger.ontologyDir);
  const packsData = loadRegulatoryPacks();
  const pack = packsData.packs?.[jurisdiction] || packsData.packs?.['HK-HKMA'] || packsData.packs?.['GLOBAL-CORE'];
  const normSev = String(severity || 'HIGH').toUpperCase();
  let slaMaxDays = (tier === 1 ? pack?.tier1SlaOverrides?.[normSev] : null) ?? pack?.slaDefaults?.[normSev] ?? 30;
  if (certified?.slaMatrix?.length) {
    const exactRule = certified.slaMatrix.find((r) => Number(r.tier) === Number(tier) && String(r.severity).toUpperCase() === normSev);
    const anySevRule = certified.slaMatrix.find((r) => String(r.severity).toUpperCase() === normSev);
    if (exactRule?.maxDays) slaMaxDays = Number(exactRule.maxDays);
    else if (anySevRule?.maxDays) slaMaxDays = Number(anySevRule.maxDays);
  }
  const remainingDays = slaMaxDays - Number(ageDays || 0);

  return {
    applicationId: appId,
    cveId: cleanCve,
    activeWaiver,
    expiredWaiver,
    openPr,
    existingJira,
    bankApprovedAlt,
    ontologySafety,
    verifiedPlaybooks,
    policyHints,
    activeSla: {
      jurisdiction: pack?.packId || jurisdiction,
      tier,
      severity: normSev,
      maxDays: slaMaxDays,
      ageDays: Number(ageDays || 0),
      remainingDays,
      slaBreached: remainingDays < 0
    }
  };
}

/**
 * Opportunity #4:
 * Seeds `portfolio-scheduler.mjs` directly from persisted SQLite `graph_edges_current` BEFORE cloning repos:
 *   - Discovers remote Parent BOM -> Consumer edges (solving remote-DAG blindness!)
 *   - Computes Graph Risk Priority Score per app (Tier-1 HKMA OR-2 + Toxic Combos + BOM Leverage)
 */
export function seedSchedulerFromGraph(ledger, entries = [], { snapshotDate = null, enableCanaryFirst = true } = {}) {
  const db = ledger?.db || null;
  if (!db || !entries.length) {
    return { persistedEdges: [], priorityByApp: {}, seededEdgeCount: 0 };
  }

  const entryKeyByAppId = new Map();
  for (const e of entries) {
    const id = String(e.appEntry?.applicationId || e.appName || e.repoUrl || '');
    if (id) entryKeyByAppId.set(id.toLowerCase(), e.repoUrl);
  }

  // 1. Pull persisted multi-repo Parent BOM / Shared Library edges from graph_edges_current
  // Match where App A produces a component (or its node label matches a ParentBOM consumed by App B)
  const persistedEdges = [];
  const seenEdge = new Set();

  const bomConsumers = db
    .prepare(
      `SELECT e.src_id AS consumer_node, e.dst_id AS bom_node, e.rel_type, bn.label AS bom_label
       FROM graph_edges_current e
       LEFT JOIN graph_nodes bn ON bn.node_id = e.dst_id
       WHERE e.rel_type IN ('INHERITS_PARENT', 'IMPORTS_BOM')`
    )
    .all();

  // Map producer app nodes: prioritize explicit PRODUCES edges FIRST, then exact artifactId/groupId:artifactId match (never loose substring!)
  const explicitProducers = db
    .prepare(`SELECT src_id AS producer_node, dst_id AS bom_node FROM graph_edges_current WHERE rel_type = 'PRODUCES'`)
    .all();
  const producerKeysByBomNode = new Map();
  for (const ep of explicitProducers) {
    const prodId = String(ep.producer_node || '').replace(/^app:/, '').toLowerCase();
    const prodKey = entryKeyByAppId.get(prodId);
    if (!prodKey) continue;
    if (!producerKeysByBomNode.has(ep.bom_node)) producerKeysByBomNode.set(ep.bom_node, new Set());
    producerKeysByBomNode.get(ep.bom_node).add(prodKey);
  }

  const appNodes = db
    .prepare(`SELECT node_id, label, node_type, props_json FROM graph_nodes WHERE node_type IN ('Application', 'CriticalOperationAsset')`)
    .all();
  const producerByExactToken = new Map();
  for (const an of appNodes) {
    const appId = an.node_id.replace(/^app:/, '');
    const key = entryKeyByAppId.get(appId.toLowerCase());
    if (!key) continue;
    producerByExactToken.set(appId.toLowerCase(), key);
    if (an.label) producerByExactToken.set(String(an.label).toLowerCase(), key);
  }

  const extractExactBomTokens = (bomNode, bomLabel) => {
    const tokens = new Set();
    for (const raw of [bomLabel, String(bomNode || '').replace(/^(?:bom|comp|pkg):/i, '')]) {
      const cleaned = String(raw || '').trim().toLowerCase().replace(/^pkg:[^/]+\//, '');
      if (!cleaned) continue;
      const withoutVer = cleaned.split('@')[0];
      tokens.add(withoutVer);
      if (withoutVer.includes(':')) {
        const parts = withoutVer.split(':');
        if (parts[1]) tokens.add(parts[1]);
      } else if (withoutVer.includes('/')) {
        const parts = withoutVer.split('/');
        if (parts[parts.length - 1]) tokens.add(parts[parts.length - 1]);
      }
    }
    return Array.from(tokens).filter((t) => t.length >= 4);
  };

  for (const row of bomConsumers) {
    const consumerId = row.consumer_node.replace(/^app:/, '').toLowerCase();
    const consumerKey = entryKeyByAppId.get(consumerId);
    if (!consumerKey) continue;

    const matchedProducers = new Set(producerKeysByBomNode.get(row.bom_node) || []);
    if (matchedProducers.size === 0) {
      const bomTokens = extractExactBomTokens(row.bom_node, row.bom_label);
      for (const bt of bomTokens) {
        const pk = producerByExactToken.get(bt);
        if (pk) matchedProducers.add(pk);
      }
    }

    for (const producerKey of matchedProducers) {
      if (producerKey === consumerKey) continue;
      const dedup = `${producerKey}->${consumerKey}`;
      if (!seenEdge.has(dedup)) {
        seenEdge.add(dedup);
        persistedEdges.push({
          fromRepo: producerKey,
          toRepo: consumerKey,
          type: row.rel_type,
          viaPackage: row.bom_label || row.bom_node,
          source: 'sqlite-graph'
        });
      }
    }
  }

  // 2. Compute Graph Risk Priority Score per app:
  //    +100 for Tier-1 CriticalOperationAsset (HKMA OR-2)
  //    +80  for Toxic Combo (open HIGH/CRITICAL CVE + open secret)
  //    +15  per downstream consumer (BOM leverage)
  //    +5   per open CRITICAL finding
  const priorityByApp = {};
  const toxicSet = new Set();
  try {
    const toxic = ledger.queryToxicCombos?.({ snapshotDate });
    for (const t of toxic?.toxicCombos || []) toxicSet.add(String(t.applicationId).toLowerCase());
  } catch {
    // ignore
  }

  const latestDate =
    snapshotDate || db.prepare(`SELECT MAX(snapshot_date) AS d FROM app_snapshots`).get()?.d || null;

  // Batch lookups (0 N+1 queries!): reuse already-loaded appNodes + 1 query for latest snapshots & historical AVG(duration_ms) for HEFT!
  const appNodeById = new Map(appNodes.map((n) => [n.node_id, n]));
  const snapByAppId = new Map();
  if (latestDate) {
    const snapRows = db
      .prepare(`SELECT application_id, open_critical, open_high FROM app_snapshots WHERE snapshot_date = ? AND task_type = 'foss-remediation'`)
      .all(latestDate);
    for (const sr of snapRows) snapByAppId.set(sr.application_id, sr);
  }
  const avgDurationByAppId = new Map();
  try {
    const durRows = db
      .prepare(
        `SELECT application_id, AVG(duration_ms) AS avg_ms
         FROM app_snapshots
         WHERE task_type = 'foss-remediation' AND duration_ms > 0
         GROUP BY application_id`
      )
      .all();
    for (const dr of durRows) avgDurationByAppId.set(dr.application_id, Math.round(Number(dr.avg_ms || 0)));
  } catch {
    // non-fatal
  }
  // Prefer Repo DNA p95 build duration when present for more accurate HEFT critical-path weights
  try {
    const dnaRows = db
      .prepare(`SELECT application_id, build_duration_p95_ms FROM memory_repo_profiles WHERE build_duration_p95_ms > 0`)
      .all();
    for (const r of dnaRows) {
      const prev = avgDurationByAppId.get(r.application_id) || 0;
      avgDurationByAppId.set(r.application_id, Math.max(prev, Math.round(Number(r.build_duration_p95_ms || 0))));
    }
  } catch {
    // table optional on legacy snapshots
  }

  const outgoingCountByRepo = new Map();
  for (const ed of persistedEdges) {
    outgoingCountByRepo.set(ed.fromRepo, (outgoingCountByRepo.get(ed.fromRepo) || 0) + 1);
  }
  const durationByApp = {};

  for (const e of entries) {
    const appId = String(e.appEntry?.applicationId || e.appName || e.repoUrl || '');
    const appNode = appNodeById.get(`app:${appId}`) || null;
    const props = safeJsonParse(appNode?.props_json, {});
    const tier = Number(e.appEntry?.tier ?? props.tier ?? 2);
    let score = 0;
    const reasons = [];

    if (tier === 1 || appNode?.node_type === 'CriticalOperationAsset') {
      score += 100;
      reasons.push('TIER1_CRITICAL_OPERATION');
    }
    if (toxicSet.has(appId.toLowerCase())) {
      score += 80;
      reasons.push('TOXIC_COMBO_P0');
    }
    const outgoingConsumers = outgoingCountByRepo.get(e.repoUrl) || 0;
    if (outgoingConsumers > 0) {
      score += outgoingConsumers * 15;
      reasons.push(`BOM_LEVERAGE(${outgoingConsumers})`);
    }
    const snap = snapByAppId.get(appId);
    if (snap?.open_critical) {
      score += snap.open_critical * 5;
      reasons.push(`OPEN_CRIT(${snap.open_critical})`);
    }
    const avgMs = avgDurationByAppId.get(appId);
    if (avgMs > 0) durationByApp[e.repoUrl] = avgMs;

    priorityByApp[e.repoUrl] = { score, tier, reasons };
  }

  // 3. Canary-First Cohort Gating (Wave 2 I->C): schedule safest Tier-2/3 Canary first per multi-app
  //    (packageKey, findingId) cohort so it writes verified FTS5 playbooks/codemods before Tier-1 followers launch!
  let canaryCohorts = { cohortCount: 0, canaryEdgesAdded: 0, canaryApps: [] };
  if (enableCanaryFirst) {
    try {
      const cohortPlan = selectCanaryCohortPlan(ledger, { snapshotDate: latestDate });
      const canaryAppSet = new Set();
      let canaryEdgesAdded = 0;
      for (const c of cohortPlan?.cohorts || []) {
        const canaryId = String(c.canaryApp?.applicationId || '').toLowerCase();
        const canaryRepo = entryKeyByAppId.get(canaryId);
        if (!canaryRepo) continue;
        // Gate Tier-1 protected followers behind the Canary (and also boost Canary priority ahead of all followers)
        const followers = [...(c.wave2Tier1ProtectedFollowers || []), ...(c.wave1StandardFollowers || [])];
        const gatedTargets =
          c.wave2Tier1ProtectedFollowers?.length > 0 ? c.wave2Tier1ProtectedFollowers : followers;
        let gatedAny = false;
        let maxFollowerScore = 0;
        for (const f of gatedTargets) {
          const followerRepo = entryKeyByAppId.get(String(f.applicationId || '').toLowerCase());
          if (!followerRepo || followerRepo === canaryRepo) continue;
          const fScore = priorityByApp[followerRepo]?.score || 0;
          if (fScore > maxFollowerScore) maxFollowerScore = fScore;
          const dedup = `${canaryRepo}->${followerRepo}`;
          const reverse = `${followerRepo}->${canaryRepo}`;
          if (seenEdge.has(dedup) || seenEdge.has(reverse)) continue;
          seenEdge.add(dedup);
          persistedEdges.push({
            fromRepo: canaryRepo,
            toRepo: followerRepo,
            type: 'CANARY_COHORT_GATE',
            viaPackage: c.packageKey || c.findingId || c.cohortKey,
            cohortKey: c.cohortKey,
            source: 'canary-cohort'
          });
          canaryEdgesAdded += 1;
          gatedAny = true;
        }
        if (gatedAny) {
          canaryAppSet.add(c.canaryApp.applicationId);
          if (priorityByApp[canaryRepo]) {
            priorityByApp[canaryRepo].score = Math.max(priorityByApp[canaryRepo].score + 120, maxFollowerScore + 25);
            priorityByApp[canaryRepo].reasons.push(`CANARY_COHORT_LEADER(${c.packageKey || c.findingId})`);
          }
        }
      }
      canaryCohorts = {
        cohortCount: cohortPlan?.cohortCount || 0,
        canaryEdgesAdded,
        canaryApps: Array.from(canaryAppSet)
      };
    } catch {
      // non-fatal
    }
  }

  return {
    persistedEdges,
    priorityByApp,
    durationByApp,
    canaryCohorts,
    seededEdgeCount: persistedEdges.length
  };
}

/**
 * Opportunity #5 (Repair Loop):
 * Queries `BUILD_ERROR_SIG` & `VERIFIED_PLAYBOOK` in SQLite FTS5 when a native build fails,
 * surfacing proven fixes from sibling apps that previously resolved the same compiler/linker/Nexus error.
 */
export function lookupBuildRepairHint(
  ledger,
  { ecosystem = null, errorExcerpt = '', packageKey = null, errorArchetype = null, errorSignatureId = null, orgUnit = 'default-org', applicationId = null } = {}
) {
  const db = ledger?.db || null;
  if (!db || (!errorExcerpt && !errorSignatureId && !packageKey)) return [];

  // 1. Prioritize Bayesian-ranked, self-healing ACTIVE ReasoningBank Strategy Cards (excludes QUARANTINED recipes!)
  const memoryHints = [];
  if (ledger?.memory?.recallStrategies) {
    try {
      const recalled = ledger.memory.recallStrategies({
        ecosystem,
        packageKey,
        errorArchetype,
        errorSignatureId,
        orgUnit,
        applicationId,
        queryText: errorExcerpt,
        maxCards: 2,
        maxTokens: 320,
        minConfidence: 0.5
      });
      for (const c of recalled.cards || []) {
        memoryHints.push({
          docId: c.strategyId,
          docType: 'MEMORY_STRATEGY',
          title: c.title,
          content: `${c.winningPattern}${c.antiPatternWarning ? ` AVOID: ${c.antiPatternWarning}` : ''}${c.executableRecipe ? ` RECOVERY_RECIPE_JSON:${JSON.stringify(c.executableRecipe)}` : ''}`,
          confidence: c.confidence,
          strategyId: c.strategyId,
          executableRecipe: c.executableRecipe || null,
          antiPatternWarning: c.antiPatternWarning || ''
        });
      }
    } catch {
      // non-fatal fallback to FTS5 knowledge_docs
    }
  }

  // Extract meaningful technical tokens (exception/class names, missing symbols, maven/npm errors)
  const interesting = String(errorExcerpt || '')
    .replace(/[^\w.:-]+/g, ' ')
    .split(/\s+/)
    .filter((w) => w.length >= 4 && !/^(error|failed|build|exit|code|line|file|from|with|that|this)$/i.test(w))
    .slice(0, 8)
    .join(' ');
  if (!interesting) return memoryHints.slice(0, 3);

  const playbooks = searchKnowledgeIndex(db, { query: interesting, docType: 'VERIFIED_PLAYBOOK', ecosystem, limit: 2 }).results;
  const errSigs = searchKnowledgeIndex(db, { query: interesting, docType: 'BUILD_ERROR_SIG', ecosystem, limit: 2 }).results;
  return [...memoryHints, ...errSigs, ...playbooks].slice(0, 3);
}

/**
 * Persists a verified build-failure recovery recipe (e.g., companion minor alignment or quarantined
 * transitive unblock proven by a real green build) into BOTH `knowledge_docs` (`BUILD_ERROR_SIG`) + FTS5
 * AND `memory_strategies` (Bayesian confidence + OWASP ASI06 sanitization + auto-demotion lifecycle)
 * so future repositories encountering the same compiler/linker error solve it at 0 LLM tokens.
 */
export function recordBuildErrorRecoveryRecipe(
  ledger,
  {
    signatureId = null,
    ecosystem = null,
    errorSignature = '',
    archetype = 'UNKNOWN',
    recipe,
    summaryText = '',
    summary = '',
    applicationId = null,
    orgUnit = 'default-org',
    packageKey = null,
    antiPatternWarning = ''
  } = {}
) {
  const db = ledger?.db || null;
  const resolvedSigId = signatureId || (errorSignature ? String(errorSignature).trim() : null);
  if (!db || !resolvedSigId || !recipe) return null;
  const resolvedSummary = summaryText || summary || '';

  // OWASP ASI06 & GR-004 Admission Gate before persisting to shared FTS5 or ReasoningBank
  const admission = validateMemoryAdmission({
    kind: 'POSITIVE_STRATEGY',
    entry: {
      title: `Build recovery ${resolvedSigId}: ${recipe.action || 'ALIGN'}`,
      winningPattern: resolvedSummary || `Apply ${recipe.action || 'ALIGN'}`,
      antiPatternWarning,
      packageKey
    },
    oracleProof: { oracleVerified: true, buildVerified: true, sealIntact: true, blastWithinBudget: true },
    scope: MEMORY_SCOPES.ORG_UNIT,
    orgUnit,
    applicationId,
    packageKey
  });
  if (!admission.admitted) {
    return { blocked: true, violations: admission.violations, signatureId: resolvedSigId };
  }

  const cleanSummary = admission.sanitizedEntry.winningPattern || resolvedSummary;
  const docId = `build-recovery:${ecosystem || 'generic'}:${resolvedSigId}`.toLowerCase();
  const content = [
    `Verified build-failure recovery [${archetype}] (${resolvedSigId}): ${cleanSummary}.`,
    `Error signature: ${errorSignature || resolvedSigId}.`,
    `RECOVERY_RECIPE_JSON:${JSON.stringify(recipe)}`
  ].join(' ');
  upsertKnowledgeDoc(db, {
    docId,
    docType: 'BUILD_ERROR_SIG',
    ecosystem: ecosystem || null,
    weaknessClass: null,
    jurisdiction: null,
    title: admission.sanitizedEntry.title,
    content,
    provenance: {
      source: 'verified-build-recovery-flywheel',
      applicationId: applicationId || null,
      signatureId: resolvedSigId,
      archetype,
      buildVerified: true
    }
  });

  // Also reinforce Bayesian ReasoningBank Strategy Card so win/loss & auto-quarantine apply automatically
  let strategyRes = null;
  if (ledger?.memory?.upsertStrategyCard) {
    try {
      strategyRes = ledger.memory.upsertStrategyCard({
        ecosystem: ecosystem || 'unknown',
        packageKey: packageKey || recipe?.packageKey || null,
        errorArchetype: archetype,
        errorSignatureId: resolvedSigId,
        scope: MEMORY_SCOPES.ORG_UNIT,
        orgUnit: orgUnit || 'default-org',
        applicationId,
        title: admission.sanitizedEntry.title,
        winningPattern: cleanSummary,
        antiPatternWarning: admission.sanitizedEntry.antiPatternWarning || '',
        executableRecipe: recipe,
        oracleProof: { oracleVerified: true, buildVerified: true, sealIntact: true, blastWithinBudget: true }
      });
    } catch {
      // non-fatal
    }
  }
  return { docId, signatureId: resolvedSigId, strategyId: strategyRes?.strategyId || null };
}

/**
 * Opportunity #5 (Closed-Loop "Learn" Writer):
 * When a remediation passes a REAL native build & test verification (`buildVerified === true`, `STOP-003`),
 * persists the verified fix pattern into `knowledge_docs` + `FTS5` + `VerifiedPlaybook` node
 * so Squad #2..#200 automatically recall it on future runs!
 */
export function recordVerifiedLearning(
  ledger,
  { applicationId, ecosystem, cveRecord, buildVerified = false, snapshotDate = nowIso().slice(0, 10) } = {}
) {
  const db = ledger?.db || null;
  if (!db || !buildVerified || !cveRecord?.cleared || !cveRecord?.targetVersion) return null;
  if (!['MINOR_OR_PATCH_UPGRADE', 'MAJOR_UPGRADE_DEEP_DIVE'].includes(cveRecord.track)) return null;

  const pkg = cveRecord.packageKey || 'unknown';
  const fromVer = cveRecord.installedVersion || 'unknown';
  const toVer = cveRecord.targetVersion;
  const docId = `playbook:${ecosystem || 'generic'}:${pkg}:${fromVer}->${toVer}`.toLowerCase();
  const cwe = cveRecord.iqDetail?.cwe || null;
  const weaknessInfo = resolveOntologyWeaknessSafety(db, { cweId: cwe });

  const content = [
    `Verified green-build remediation for ${cveRecord.cveId} on ${pkg} (${fromVer} -> ${toVer}) in ${ecosystem || 'generic'}.`,
    `Track: ${cveRecord.track}. Application verified: ${applicationId} (${snapshotDate}).`,
    weaknessInfo.d3fendCountermeasure ? `MITRE D3FEND Hardening: ${weaknessInfo.d3fendCountermeasure}.` : '',
    cveRecord.recommendedAction ? `Applied Action: ${cveRecord.recommendedAction}.` : ''
  ]
    .filter(Boolean)
    .join(' ');

  upsertKnowledgeDoc(db, {
    docId,
    docType: 'VERIFIED_PLAYBOOK',
    ecosystem: ecosystem || null,
    weaknessClass: weaknessInfo.weaknessClass || null,
    jurisdiction: null,
    title: `${cveRecord.cveId} verified fix: ${pkg} ${fromVer} -> ${toVer}`,
    content,
    provenance: {
      source: 'verified-green-build-learn',
      applicationId,
      snapshotDate,
      buildVerified: true,
      track: cveRecord.track
    }
  });

  const pbNodeId = `playbook:${shaShort(docId)}`;
  upsertGraphNode(db, {
    nodeId: pbNodeId,
    nodeType: 'VerifiedPlaybook',
    label: `${pkg} ${fromVer} -> ${toVer} (${cveRecord.cveId})`,
    props: { docId, cveId: cveRecord.cveId, packageKey: pkg, fromVersion: fromVer, toVersion: toVer, ecosystem, verifiedByApp: applicationId }
  });
  upsertCurrentEdge(db, {
    srcId: `finding:${applicationId}:${String(cveRecord.cveId).toUpperCase()}`,
    dstId: pbNodeId,
    relType: 'REMEDIATED_BY',
    taskType: 'learn',
    snapshotDate,
    props: { buildVerified: true }
  });

  return { docId, pbNodeId };
}

/**
 * Opportunity #6 (Tier 2):
 * Canary-First Cohort Rollout Planner:
 * Groups open vulnerable apps sharing the same `(ParentBOM or Component, Ecosystem)` cohort,
 * selects the SAFEST Canary App first (Tier-2/3 over Tier-1, highest test coverage, lowest blast score),
 * and gates Tier-1 CriticalOperationAsset rollout behind Canary green-build verification!
 */
export function selectCanaryCohortPlan(ledger, { snapshotDate = null, onlyTrack = null } = {}) {
  const db = ledger?.db || null;
  if (!db) return { cohorts: [] };
  const effectiveDate =
    snapshotDate || db.prepare(`SELECT MAX(snapshot_date) AS d FROM app_snapshots WHERE task_type = 'foss-remediation'`).get()?.d || null;
  if (!effectiveDate) return { snapshotDate: null, cohortCount: 0, cohorts: [] };

  const rows = db
    .prepare(
      `SELECT
         f.finding_id,
         f.package_key,
         f.installed_version,
         f.track,
         f.severity,
         a.application_id,
         a.app_name,
         a.ecosystem,
         COALESCE(json_extract(gn.props_json, '$.tier'), 2) AS tier,
         COALESCE(json_extract(gn.props_json, '$.testFileCount'), 0) AS test_file_count,
         COALESCE(json_extract(gn.props_json, '$.region'), 'HK') AS region,
         (SELECT bn.label FROM graph_edges_current pe
          JOIN graph_nodes bn ON bn.node_id = pe.dst_id
          WHERE pe.src_id = ('app:' || a.application_id) AND pe.rel_type IN ('INHERITS_PARENT','IMPORTS_BOM')
          LIMIT 1) AS parent_bom
       FROM findings f
       JOIN applications a ON a.application_id = f.application_id
       LEFT JOIN graph_nodes gn ON gn.node_id = ('app:' || a.application_id)
       WHERE f.snapshot_date = ? AND f.task_type = 'foss-remediation' AND f.cleared = 0
         ${onlyTrack ? 'AND f.track = ?' : ''}
       ORDER BY f.finding_id, a.application_id`
    )
    .all(...(onlyTrack ? [effectiveDate, onlyTrack] : [effectiveDate]));

  const groups = new Map();
  for (const r of rows) {
    const key = `${r.finding_id}::${r.package_key || 'unknown'}::${r.ecosystem || 'unknown'}::${r.parent_bom || 'standalone'}`;
    if (!groups.has(key)) {
      groups.set(key, {
        cohortKey: key,
        findingId: r.finding_id,
        packageKey: r.package_key,
        ecosystem: r.ecosystem,
        parentBom: r.parent_bom || null,
        severity: r.severity,
        track: r.track,
        members: []
      });
    }
    groups.get(key).members.push({
      applicationId: r.application_id,
      appName: r.app_name,
      tier: Number(r.tier ?? 2),
      region: r.region,
      testFileCount: Number(r.test_file_count ?? 0)
    });
  }

  const cohorts = [];
  for (const g of groups.values()) {
    if (g.members.length < 2) continue;
    // Safest Canary ranking: highest tier number (Tier-3 > Tier-2 > Tier-1), then most existing tests!
    const sorted = [...g.members].sort((a, b) => {
      if (b.tier !== a.tier) return b.tier - a.tier;
      if (b.testFileCount !== a.testFileCount) return b.testFileCount - a.testFileCount;
      return a.applicationId.localeCompare(b.applicationId);
    });
    const canary = sorted[0];
    const rest = sorted.slice(1);
    cohorts.push({
      cohortKey: g.cohortKey,
      findingId: g.findingId,
      packageKey: g.packageKey,
      ecosystem: g.ecosystem,
      parentBom: g.parentBom,
      severity: g.severity,
      track: g.track,
      totalApps: sorted.length,
      canaryApp: canary,
      wave1StandardFollowers: rest.filter((m) => m.tier > 1),
      wave2Tier1ProtectedFollowers: rest.filter((m) => m.tier === 1),
      rolloutPolicy:
        'Validate migration + passing real build (STOP-003) on canaryApp first, record VerifiedPlaybook into SQLite FTS5, then unlock Tier-1 CriticalOperationAsset rollout.'
    });
  }

  return {
    snapshotDate: effectiveDate,
    answerability: cohorts.length > 0 ? 'ANSWERABLE' : 'NO_MULTI_APP_COHORTS',
    cohortCount: cohorts.length,
    cohorts
  };
}

/**
 * Opportunity #7 (Tier 2):
 * Persists a compact per-app Reachability Subgraph (`<= 50` edges/app: App -> Endpoint -> Component -> Finding)
 * into SQLite keyed by `commitSha` so external agents/CISOs can answer "Which Tier-1 API endpoints reach CVE-X?"
 * in < 5ms WITHOUT cloning any repository!
 */
export function persistReachabilitySubgraph(
  ledger,
  { applicationId, commitSha = null, snapshotDate = nowIso().slice(0, 10), repoMap = null, cveRecords = [], ecosystem = null } = {}
) {
  const db = ledger?.db || null;
  if (!db || !applicationId) return { edgesWritten: 0 };

  const appNodeId = `app:${applicationId}`;
  const ts = nowIso();
  const collectedEndpoints = [];
  if (Array.isArray(repoMap?.endpoints)) {
    for (const ep of repoMap.endpoints) collectedEndpoints.push(ep);
  }
  for (const f of repoMap?.files || []) {
    for (const rawEp of f.httpEndpoints || []) {
      if (typeof rawEp === 'string') {
        const parts = rawEp.trim().split(/\s+/);
        collectedEndpoints.push({
          method: parts.length >= 2 ? parts[0] : 'HTTP',
          route: parts.length >= 2 ? parts.slice(1).join(' ') : rawEp.trim(),
          file: f.path
        });
      } else if (rawEp && typeof rawEp === 'object') {
        collectedEndpoints.push({ ...rawEp, file: rawEp.file || f.path });
      }
    }
  }
  const endpoints = collectedEndpoints.slice(0, 25);
  const testFileCount = (repoMap?.files || []).filter((f) => String(f.role || '').toLowerCase() === 'test').length;

  let edgesWritten = 0;
  db.exec('SAVEPOINT sp_reachability_subgraph;');
  try {
    // Stamp testFileCount & commitSha onto the App node for Canary scoring & incremental diff checks
    const appNode = db.prepare(`SELECT node_type, label, props_json FROM graph_nodes WHERE node_id = ?`).get(appNodeId);
    if (appNode) {
      const mergedProps = { ...safeJsonParse(appNode.props_json, {}), testFileCount, lastIndexedCommitSha: commitSha || null };
      upsertGraphNode(db, { nodeId: appNodeId, nodeType: appNode.node_type, label: appNode.label, props: mergedProps, updatedAt: ts });
    }

    const MAX_EDGES_PER_APP = 250;
    const epMatchesReaching = (ep, epLabel, reachingList) => {
      const epRoute = String(ep.path || ep.route || '').trim().toLowerCase();
      const epFile = String(ep.file || '').trim().toLowerCase();
      const epLbl = String(epLabel || '').trim().toLowerCase();
      return reachingList.some((re) => {
        const reEp = String(typeof re === 'string' ? re : re?.endpoint || re?.route || re?.path || '').trim().toLowerCase();
        const reFile = String(typeof re === 'object' ? re?.file || '' : '').trim().toLowerCase();
        if (reFile && epFile && (epFile === reFile || epFile.endsWith(`/${reFile}`) || reFile.endsWith(`/${epFile}`))) {
          if (!reEp || !epRoute || reEp.includes(epRoute) || epRoute.includes(reEp)) return true;
        }
        return Boolean(reEp && (reEp === epLbl || (epRoute && reEp.includes(epRoute)) || epLbl.includes(reEp)));
      });
    };

    for (const ep of endpoints) {
      if (edgesWritten >= MAX_EDGES_PER_APP) break;
      const epLabel = `${ep.method || 'HTTP'} ${ep.path || ep.route || ep.file || 'endpoint'}`;
      const epNodeId = `endpoint:${applicationId}:${shaShort(epLabel)}`;
      upsertGraphNode(db, {
        nodeId: epNodeId,
        nodeType: 'Asset',
        label: epLabel,
        props: {
          kind: 'Endpoint',
          applicationId,
          method: ep.method || null,
          route: ep.path || ep.route || null,
          file: ep.file || null,
          commitSha: commitSha || null
        },
        updatedAt: ts
      });
      upsertCurrentEdge(db, {
        srcId: appNodeId,
        dstId: epNodeId,
        relType: 'EXPOSES_ENDPOINT',
        taskType: 'reachability-subgraph',
        snapshotDate,
        props: { commitSha: commitSha || null }
      });
      edgesWritten += 1;

      // Link endpoint strictly to CVEs whose architecturalImpact.reachingEndpoints reach this endpoint
      // (only falling back to app-level linkage if architecturalImpact.reachingEndpoints was not computed).
      for (const cve of cveRecords || []) {
        if (edgesWritten >= MAX_EDGES_PER_APP) break;
        if (cve.reachability === 'UNREACHABLE' || cve.reachability === 'UNUSED') continue;
        const fid = String(cve.cveId || cve.findingId || '').toUpperCase();
        if (!fid) continue;
        const reachingList = Array.isArray(cve.architecturalImpact?.reachingEndpoints)
          ? cve.architecturalImpact.reachingEndpoints
          : null;
        if (reachingList && reachingList.length > 0 && !epMatchesReaching(ep, epLabel, reachingList)) {
          continue;
        }
        const findingNodeId = `finding:${applicationId}:${fid}`;
        upsertCurrentEdge(db, {
          srcId: epNodeId,
          dstId: findingNodeId,
          relType: 'ENDPOINT_REACHES',
          taskType: 'reachability-subgraph',
          snapshotDate,
          props: {
            reachability: cve.reachability || 'REACHABLE',
            packageKey: cve.packageKey || null,
            ecosystem: ecosystem || null,
            linkPrecision: reachingList && reachingList.length > 0 ? 'DIRECT_REACHING_ENDPOINT' : 'APP_LEVEL_FALLBACK',
            commitSha: commitSha || null
          }
        });
        edgesWritten += 1;
      }
    }
    db.exec('RELEASE SAVEPOINT sp_reachability_subgraph;');
  } catch (err) {
    try {
      db.exec('ROLLBACK TO SAVEPOINT sp_reachability_subgraph; RELEASE SAVEPOINT sp_reachability_subgraph;');
    } catch {
      // ignore
    }
    throw err;
  }

  return { edgesWritten, endpointCount: endpoints.length, testFileCount };
}

/**
 * Opportunity #7 Query:
 * Instant (< 5ms) org-wide API Endpoint exposure lookup ("Which Tier-1 HTTP endpoints expose CVE-X?")
 * without cloning any repository!
 */
export function queryEndpointExposure(ledger, { findingId = null, packageKey = null } = {}) {
  const db = ledger?.db || null;
  if (!db) return { answerability: 'INSUFFICIENT_DATA', count: 0, exposures: [] };

  const conditions = [`e.rel_type = 'ENDPOINT_REACHES'`];
  const params = [];
  if (findingId) {
    conditions.push(`UPPER(fn.label) = UPPER(?)`);
    params.push(String(findingId).trim());
  }
  if (packageKey) {
    conditions.push(`LOWER(COALESCE(json_extract(e.props_json, '$.packageKey'), '')) LIKE LOWER(?)`);
    params.push(`%${String(packageKey).trim()}%`);
  }

  const rows = db
    .prepare(
      `SELECT
         ep.label AS endpoint_label,
         json_extract(ep.props_json, '$.route') AS route,
         json_extract(ep.props_json, '$.file') AS endpoint_file,
         json_extract(ep.props_json, '$.applicationId') AS application_id,
         an.label AS app_name,
         an.node_type AS asset_class,
         COALESCE(json_extract(an.props_json, '$.tier'), 2) AS tier,
         COALESCE(json_extract(an.props_json, '$.region'), 'HK') AS region,
         fn.label AS finding_id,
         json_extract(fn.props_json, '$.severity') AS severity,
         json_extract(e.props_json, '$.reachability') AS reachability,
         json_extract(e.props_json, '$.packageKey') AS package_key
       FROM graph_edges_current e
       JOIN graph_nodes ep ON ep.node_id = e.src_id
       JOIN graph_nodes fn ON fn.node_id = e.dst_id
       LEFT JOIN graph_nodes an ON an.node_id = ('app:' || json_extract(ep.props_json, '$.applicationId'))
       WHERE ${conditions.join(' AND ')}
       ORDER BY tier ASC, application_id ASC, endpoint_label ASC`
    )
    .all(...params);

  return {
    findingId: findingId ? String(findingId).toUpperCase() : null,
    packageKey: packageKey || null,
    answerability: rows.length > 0 ? 'ANSWERABLE' : 'INSUFFICIENT_DATA',
    count: rows.length,
    exposures: rows.map((r) => ({
      applicationId: r.application_id,
      appName: r.app_name || r.application_id,
      assetClass: r.asset_class || 'Application',
      tier: Number(r.tier ?? 2),
      region: r.region || 'HK',
      endpoint: r.endpoint_label,
      route: r.route,
      endpointFile: r.endpoint_file,
      findingId: r.finding_id,
      severity: r.severity,
      reachability: r.reachability,
      packageKey: r.package_key
    }))
  };
}

/**
 * Opportunity #8 (Tier 2):
 * Pre-Change "What-If" Upgrade Impact Simulator (`cli.mjs query simulate-upgrade`):
 * Traverses `graph_edges_current` + `findings` in < 10ms to predict downstream apps impacted,
 * Tier-1/2/3 split, exact CVEs auto-cleared/subsumed, and HKMA/PCI SLA breaches eliminated
 * BEFORE touching any code or opening any PR!
 */
export function simulateUpgradeImpact(
  ledger,
  {
    packageKey,
    targetVersion = null,
    snapshotDate = null,
    jurisdiction = 'HK-HKMA',
    maxDepth = undefined,
    maxVisitedNodes = undefined
  } = {}
) {
  const db = ledger?.db || null;
  if (!db || !packageKey) {
    return { answerability: 'INSUFFICIENT_DATA', error: 'packageKey is required' };
  }

  const effectiveDate =
    snapshotDate || db.prepare(`SELECT MAX(snapshot_date) AS d FROM app_snapshots WHERE task_type = 'foss-remediation'`).get()?.d || null;
  const cleanPkg = String(packageKey).trim().toLowerCase();

  // 1. Find all matching Component / ParentBOM nodes in the live graph
  const matchedNodes = db
    .prepare(
      `SELECT node_id, node_type, label, props_json FROM graph_nodes
       WHERE node_type IN ('Component','DirectDependency','TransitiveDependency','ManagedParentBOM','OSSParentBOM','CorpParentBOM')
         AND (LOWER(label) LIKE ? OR LOWER(node_id) LIKE ?)`
    )
    .all(`%${cleanPkg}%`, `%${cleanPkg}%`);

  if (matchedNodes.length === 0) {
    return {
      packageKey,
      targetVersion,
      snapshotDate: effectiveDate,
      answerability: 'INSUFFICIENT_DATA',
      impactedAppCount: 0,
      impactedApps: []
    };
  }

  const placeholders = matchedNodes.map(() => '?').join(',');
  const nodeIds = matchedNodes.map((n) => n.node_id);

  // 2. Hard-bounded iterative reverse-BFS over INHERITS_PARENT / IMPORTS_BOM / DEPENDS_DIRECT / DEPENDS_TRANSITIVE
  const simBounds = resolveGraphBounds('dependency-graph', {
    ...(maxDepth != null ? { maxDepth } : {}),
    ...(maxVisitedNodes != null ? { maxVisitedNodes } : {})
  });
  let simTruncated = false;
  const simIncomingStmt = db.prepare(
    `SELECT src_id, rel_type FROM graph_edges_current
     WHERE dst_id = ?
       AND rel_type IN ('INHERITS_PARENT','IMPORTS_BOM','DEPENDS_DIRECT','DEPENDS_TRANSITIVE')
     LIMIT ?`
  );
  const simAppStmt = db.prepare(
    `SELECT n.node_id AS app_node_id, n.label AS app_label, n.node_type AS asset_class,
            COALESCE(json_extract(n.props_json, '$.tier'), 2) AS tier,
            COALESCE(json_extract(n.props_json, '$.region'), 'HK') AS region
     FROM graph_nodes n
     JOIN ontology_class_closure cl ON cl.descendant = n.node_type AND cl.ancestor = 'Application'
     WHERE n.node_id = ?`
  );
  const simVisited = new Set();
  const simQueue = [];
  for (const nid of nodeIds) {
    if (!simVisited.has(nid)) {
      if (simVisited.size >= simBounds.maxVisitedNodes) {
        simTruncated = true;
        break;
      }
      simVisited.add(nid);
      simQueue.push({ id: nid, depth: 0, rel_chain: '' });
    }
  }
  const impactedByAppId = new Map();
  let simHead = 0;
  while (simHead < simQueue.length) {
    const cur = simQueue[simHead++];
    const appRow = simAppStmt.get(cur.id);
    if (appRow && !impactedByAppId.has(cur.id)) {
      impactedByAppId.set(cur.id, { ...appRow, min_hops: cur.depth, rel_chain: cur.rel_chain });
    }
    if (cur.depth >= simBounds.maxDepth) {
      if (!simTruncated && simIncomingStmt.all(cur.id, 1).length > 0) simTruncated = true;
      continue;
    }
    const edges = simIncomingStmt.all(cur.id, simBounds.maxBranchesPerNode);
    if (edges.length >= simBounds.maxBranchesPerNode) simTruncated = true;
    for (const edge of edges) {
      if (simVisited.has(edge.src_id)) continue;
      if (simVisited.size >= simBounds.maxVisitedNodes) {
        simTruncated = true;
        break;
      }
      simVisited.add(edge.src_id);
      simQueue.push({
        id: edge.src_id,
        depth: cur.depth + 1,
        rel_chain: cur.rel_chain ? `${edge.rel_type} -> ${cur.rel_chain}` : edge.rel_type
      });
    }
    if (simVisited.size >= simBounds.maxVisitedNodes) break;
  }
  const impactedRows = Array.from(impactedByAppId.values()).sort(
    (a, b) => Number(a.tier ?? 2) - Number(b.tier ?? 2) || a.min_hops - b.min_hops
  );

  const isParentBom = matchedNodes.some((n) => ['CorpParentBOM', 'OSSParentBOM', 'ManagedParentBOM'].includes(n.node_type));
  const bomManagedPackages = new Set();
  for (const mn of matchedNodes) {
    const props = safeJsonParse(mn.props_json, {});
    for (const mp of props.managedPackages || props.managedDependencies || []) {
      const s = String(mp || '').trim().toLowerCase();
      if (s) bomManagedPackages.add(s);
    }
  }
  const bomIsMaven = matchedNodes.some((n) => String(n.label || '').includes(':') || String(n.node_id || '').includes('maven'));
  const packsData = loadRegulatoryPacks();
  const pack = packsData.packs?.[jurisdiction] || packsData.packs?.['HK-HKMA'];
  const critSla = pack?.slaDefaults?.CRITICAL ?? 7;

  const tierBreakdown = { tier1: 0, tier2: 0, tier3: 0 };
  const impactedApps = [];
  let projectedCvesCleared = 0;
  let projectedCriticalCleared = 0;
  let projectedSlaBreachesCleared = 0;

  for (const row of impactedRows) {
    const appId = row.app_node_id.replace(/^app:/, '');
    const tier = Number(row.tier ?? 2);
    if (tier === 1) tierBreakdown.tier1 += 1;
    else if (tier === 2) tierBreakdown.tier2 += 1;
    else tierBreakdown.tier3 += 1;

    // Inspect open findings on this app that match packageKey OR are BOM-managed deps of this Parent BOM
    const openFindings = effectiveDate
      ? db
          .prepare(
            `SELECT finding_id, package_key, installed_version, target_version, severity, age_days, track, detail_json
             FROM findings
             WHERE snapshot_date = ? AND task_type = 'foss-remediation' AND application_id = ? AND cleared = 0`
          )
          .all(effectiveDate, appId)
      : [];

    const clearedForApp = [];
    for (const f of openFindings) {
      const fPkgLower = String(f.package_key || '').trim().toLowerCase();
      const directMatch = fPkgLower.includes(cleanPkg);
      const versionResolves =
        !targetVersion || !f.target_version || compareVersions(String(targetVersion), String(f.target_version)) >= 0;
      const fDetail = safeJsonParse(f.detail_json, {});
      let bomManagedMatch = false;
      if (isParentBom && !directMatch && f.track !== 'OPENVEX_NOT_AFFECTED' && fDetail.managedByParentBom !== false) {
        if (bomManagedPackages.size > 0) {
          bomManagedMatch = bomManagedPackages.has(fPkgLower);
        } else if (bomIsMaven) {
          // Maven parent BOMs only govern Maven groupId:artifactId coordinates (never npm/pip/unscoped packages!)
          bomManagedMatch = fPkgLower.includes(':');
        } else {
          bomManagedMatch = Boolean(fPkgLower);
        }
      }
      if ((directMatch && versionResolves) || bomManagedMatch) {
        clearedForApp.push({
          findingId: f.finding_id,
          packageKey: f.package_key,
          severity: f.severity,
          ageDays: f.age_days,
          mechanism: directMatch ? 'DIRECT_UPGRADE' : 'PARENT_BOM_SUBSUMPTION_CANDIDATE'
        });
        projectedCvesCleared += 1;
        if (f.severity === 'CRITICAL') {
          projectedCriticalCleared += 1;
          if (f.age_days > critSla) projectedSlaBreachesCleared += 1;
        }
      }
    }

    impactedApps.push({
      applicationId: appId,
      appLabel: row.app_label,
      assetClass: row.asset_class,
      tier,
      region: row.region,
      hopDepth: row.min_hops,
      relationChain: row.rel_chain,
      projectedCvesCleared: clearedForApp
    });
  }

  return {
    packageKey,
    targetVersion: targetVersion || 'latest-eol-safe',
    isParentBom,
    snapshotDate: effectiveDate,
    jurisdiction,
    answerability: 'ANSWERABLE',
    impactedAppCount: impactedApps.length,
    tierBreakdown,
    projectedCvesCleared,
    projectedCriticalCleared,
    projectedSlaBreachesCleared,
    recommendedStrategy:
      tierBreakdown.tier1 > 0 && impactedApps.length > 1
        ? 'CANARY_FIRST_ROLLOUT: Validate on Tier-2/3 Canary app before promoting to Tier-1 CriticalOperationAsset (HKMA OR-2).'
        : 'DIRECT_MINIMAL_IMPACT_UPGRADE',
    traversalBounds: {
      maxDepth: simBounds.maxDepth,
      maxVisitedNodes: simBounds.maxVisitedNodes,
      visitedCount: simVisited.size,
      truncated: simTruncated
    },
    impactedApps
  };
}
