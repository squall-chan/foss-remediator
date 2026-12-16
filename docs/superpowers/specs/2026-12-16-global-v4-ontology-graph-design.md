# Global Banking Cyber Core v4 (HK-First Rollout) — Architecture & Design Specification

**Scope:** Unified, **HK-first, global-bank-ready** evolution of `foss-remediator` v3 (Private Cyber Core Harness + Pure-Markdown External Skills) combining **Lightweight Operational Ontology (bootstrapped via Confluence/GitHub/Jira MCP + Sonatype IQ)**, **Deterministic Knowledge Graph**, **Hybrid FTS5 + Optional `Int8` Vector "Learn" Recall**, **Federated SDLC MCP**, and **Pluggable Multi-Jurisdiction Regulatory Control Packs** (with **Hong Kong HKMA** as the deep flagship pack active first, and Americas/EMEA/APAC packs ready with zero code changes).

---

## 1. Requirements Summary

### Functional Requirements
1. **HK-First Flagship Rollout on a Global-Ready Engine:**
   - **Active Flagship Pack (`HK-HKMA` + `GLOBAL-CORE`):** Deep, clause-level governance for Hong Kong banking operations (**HKMA SPM TM-G-1**, **TM-C-1 / C-RAF 2.0**, **OR-2 Operational Resilience** for Tier-1 critical operations like FPS/RTGS/CHATS/Digital Channels, **SA-2 Outsourcing/Third-Party**, and **HK PDPO** data privacy boundaries).
   - **Zero-Code Global Expansion Ready:** Pluggable declarative packs (**PCI-DSS v4.0.1**, **EU DORA**, **UK PRA SS1/21 & SS2/21**, **US FFIEC / NYDFS 23 NYCRR 500 / SOX**, **Singapore MAS TRM**, **Australia APRA CPS 234**, **Switzerland FINMA 2023/1**) alongside **NIST SSDF**, **OWASP ASVS/A03**, **ISO 27001:2022**, **MITRE CWE + D3FEND 1.0**, and **OSCAL** — activated per region/entity purely via CSV or `Agent.md`.
2. **Low-Friction Ontology Bootstrapping via Confluence MCP, GitHub, Sonatype IQ & Jira:** Never force architects to hand-author hundreds of ontology JSON rules from scratch. Bootstrap bank-specific SLAs, approved replacement libraries, corporate Parent BOMs, ownership teams, and waiver workflows from **whitelisted Confluence SDLC pages (via Confluence MCP)** + **GitHub/Git** + **Internal Sonatype IQ** + **Jira** through a **human-certified Git PR workflow** ("Bootstrap-Then-Certify") with zero unreviewed LLM mutations.
3. **Multi-Skill Semantic Unification:** Any pure-Markdown skill equipped onto the Private Cyber Core Harness (`foss-remediation`, `secret-hygiene`, future `sast`, `iac`, `container`, `license`) maps cleanly into one canonical Operational Ontology and Knowledge Graph without custom glue code.
4. **Org-Wide Supply-Chain & Compound Risk Queries:** Instant multi-hop queries for Parent-BOM upgrade leverage (`bom-leverage`), transitive CVE blast radius (`blast-graph`), cross-skill toxic combinations (`toxic-combos`), and HKMA/global regulator-to-evidence traceability (`regulatory-posture`).
5. **Federated SDLC Context Without RBAC Leakage:** Connect OpenCode to **Confluence, Jira, and GitHub (and ServiceNow)** via user-scoped MCP while syncing only thin, non-sensitive pointers (`jira_key`, `waiver_expiry`, `pr_url`, `confluence_page_id`, `codeowner_team`) locally.
6. **Verified "Learn" Loop (Stolen from `NVIDIA/auto-ontology`):** Fold *only* human-merged Track D PR patterns and approved Track E library replacements back into local hybrid recall so Squad #2..#200 reuse proven fixes with minimal LLM tokens.

### Non-Functional Requirements (NFRs) & Hard Budgets

| Category | Target / Constraint |
| :--- | :--- |
| **Accuracy (Safety-Critical)** | **0% false `UNREACHABLE`** (fail-closed + Ontology runtime-weakness rules); **100% deterministic** CVE matching, SemVer/EOL (`GR-009`), entity canonicalization, and compliance gating (`STOP-003`). |
| **Accuracy (GraphRAG / Agents)** | Schema-grounded `foss_query` with explicit SQL provenance + `ANSWERABLE / INSUFFICIENT_DATA` check (no hallucinated joins or invented waivers). |
| **Performance (Query Latency)** | `< 15 ms` p99 for multi-hop graph CTEs (`bom-leverage`, `blast-graph`, `toxic-combos`) up to `250,000` live edges; `< 5 ms` p99 for pre-filtered `FTS5` + `Int8` hybrid playbook search up to `25,000` docs. |
| **Performance (Storage Growth)** | `< 150 MB` per year per 1,000-app region (achieved via **Current-Graph + Delta-Edge History**, avoiding 95%+ storage bloat). |
| **Performance (Concurrency)** | 0 WAL write-lock stalls during parallel daily scans (single `BEGIN IMMEDIATE ... COMMIT` batch transaction per completed app worker). |
| **Deployment & Sandbox Portability** | **Zero external server dependencies** (built-in Node 24 `node:sqlite` / SQLite `3.53.0` + `FTS5`); runs inside locked-down OpenCode/Docker sandboxes with a single mounted `.sqlite` file (`--db-path` / `FOSS_LEDGER_DB_PATH`). |
| **Data Residency & RBAC Security** | Sovereign regional ledgers (EMEA / APAC / Americas / Restricted Entities) with PII-free global rollup; zero centralized bulk crawl of Confluence/Jira text; prompt-injection sanitization; HITL-only writes (SOX/DORA SoD). |

---

## 2. High-Level Global Architecture

```mermaid
flowchart TB
    subgraph Sovereign["Sovereign Regional Mounted Folder (Single Persistent Volume: e.g. /mnt/hk-cyber-data/)"]
        ONTFILES["Persisted Ontology Directory (<dirname(dbPath)>/ontology/)<br/>ontology-certified.json · ontology-bootstrap-draft.json<br/>ONTOLOGY_BOOTSTRAP_REVIEW.md · history/ · drift-status.json"]
        L1["Layer 1: Relational Daily Ledger (cyber-ledger.sqlite WAL)<br/>runs · applications(region,tier,jurisdictions)<br/>app_snapshots · findings · daily_diffs"]
        L2["Layer 2: Operational Cyber Ontology (Auto-Hydrated from ontology/)<br/>ontology_classes · ontology_class_closure (O1)<br/>ontology_relations · ontology_constraints (SHACL-lite)<br/>Regulatory Control Packs (HK-HKMA Flagship + Global)"]
        L3["Layer 3: Deterministic Knowledge Graph<br/>entity_aliases (Canonical IDs) · graph_nodes<br/>graph_edges_current (Hot) · graph_edge_history (Delta)"]
        L4["Layer 4: Hybrid 'Learn' Knowledge Index<br/>knowledge_docs + Built-in FTS5 (BM25)<br/>+ Optional Scalar-Quantized Int8 Vec BLOBs (RRF)"]
    end

    subgraph Core["Private Cyber Core Harness (Zero-Dep Node 24 ESM)"]
        SKILLS["Pure-Markdown External Skills (0 JS Code)<br/>foss-remediation · secret-hygiene · future sast/iac<br/>(Declare ontology class & control mappings in frontmatter)"]
        DET["Deterministic Execution Plane (0% Vectors)<br/>Internal Sonatype IQ -> Multi-Nexus -> 5-Layer Reachability<br/>Parent-BOM DAG -> Mandatory Real Build -> GR-001..GR-009"]
        PROB["Probabilistic Assist Plane (Advisory Only)<br/>Playbook Recall · Whitelisted Policy Clauses<br/>Build-Error Clustering · Grounded GraphRAG"]
    end

    subgraph Federated["Federated User-Scoped OpenCode MCP (Zero Bulk Crawl)"]
        GH["GitHub MCP<br/>CODEOWNERS · Open/Stalled PRs · Draft PR"]
        JIRA["Jira / ServiceNow MCP<br/>Ticket Dedup · SLA · Active Waivers"]
        CONF["Confluence MCP (Whitelisted SDLC Spaces)<br/>CAB Freeze · Approved Alt Libraries"]
    end

    subgraph GlobalRollup["Global CISO View (Cross-Border Safe)"]
        ROLL["PII-Free & Code-Free KPI Rollup<br/>(Americas + EMEA + APAC + Restricted Entities)<br/>OSCAL Compliance Posture · Global Burn-Down"]
    end

    SKILLS --> DET
    DET -->|"1 Batch TX / App + SHACL-Lite Gate"| L1
    DET --> L2
    DET --> L3
    DET -->|"Merged PRs & Approved Waivers Only ('Learn')"| L4
    PROB <--> L4
    PROB <-->|"Schema-Grounded Read"| L2
    PROB <--> L3
    Federated <-->|"Thin Pointers Only (keys/URLs/status/TTL)"| L3
    Federated -.->|"Untrusted-Data Sandbox Wrapper"| PROB
    L1 -->|"Aggregated Non-PII Export"| ROLL
    L2 -->|"Jurisdiction Compliance Matrix"| ROLL
```

---

## 3. Core Design Pillars: Accuracy, Ontology, Graph, and Performance

### 3.1 Strict Dual-Plane Separation (Guaranteeing Accuracy)

To eliminate LLM hallucinations and vector false-positives in regulated banking workloads, the design enforces a **hard architectural wall** between two planes:

| Plane | Engine | Responsibilities | Tolerance for Probabilistic Recall |
| :--- | :--- | :--- | :---: |
| **Deterministic Truth Plane** | Pure Node ESM + SQLite Relational/Ontology/Graph SQL | CVE discovery (Internal Sonatype IQ), SemVer/EOL (`GR-009`), 5-layer reachability, Parent-BOM subsumption, canonical entity resolution (`entity_aliases`), real build verification (`STOP-003`), SHACL-lite compliance validation (`ONT-C01`..`ONT-C06`), and `GR-001`..`GR-009` guardrails. | **0% (Strictly Forbidden)** |
| **Probabilistic Assist Plane** | Built-in `FTS5` (BM25) + Optional `Int8` Vector RRF | Cross-app Track D/E migration playbook recall, whitelisted Confluence SDLC clause retrieval, nightly build-error root-cause clustering, and schema-grounded natural-language `foss_query` summaries. | **Advisory Only (Must cite provenance; cannot override any guardrail)** |

---

### 3.2 Lightweight Certified Operational Ontology (`ontology.json` + 4 SQLite Tables)

Kept intentionally lean at **10 canonical top-level classes** and **18 typed relationships** so every engineer can reason about the entire schema in 2 minutes:

```mermaid
flowchart LR
    ORG["1. OrgUnit<br/>Region · LegalEntity<br/>BusinessLine · OwnerTeam"]
    ASSET["2. Asset<br/>Application · Repository<br/>MonorepoModule · Endpoint"]
    COMP["3. Component<br/>DirectDep · TransitiveDep<br/>OSSParentBOM · CorpParentBOM"]
    FIND["4. Finding<br/>VulnerabilityFinding<br/>SecretFinding · SastFinding"]
    WEAK["5. Weakness<br/>CWE -> Deserialization ·<br/>Injection · HardcodedSecret"]
    CM["6. Countermeasure<br/>MITRE D3FEND · Track A-E<br/>ApprovedAltLib · Playbook"]
    EVID["7. Evidence<br/>BuildLog · SealedTest<br/>OpenVEX · RuntimeTrace · Waiver"]
    CTRL["8. RegulatoryControl<br/>Global (NIST/PCI/ISO)<br/>Regional (DORA/PRA/FFIEC/MAS/HKMA)"]
    WORK["9. WorkItem (Thin Ptr)<br/>JiraIssue · SNOWChange<br/>PlatformBOMTicket"]
    CHG["10. CodeChange (Thin Ptr)<br/>PullRequest · Commit"]

    ASSET -->|"OWNED_BY"| ORG
    ASSET -->|"INHERITS_PARENT / IMPORTS_BOM / DEPENDS_DIRECT"| COMP
    COMP -->|"DEPENDS_TRANSITIVE"| COMP
    ASSET -->|"HAS_FINDING"| FIND
    FIND -->|"AFFECTS"| COMP
    FIND -->|"INSTANCE_OF"| WEAK
    WEAK -->|"MITIGATED_BY"| CM
    FIND -->|"REMEDIATED_BY"| CM
    FIND -->|"VERIFIED_BY / ATTESTED_BY / WAIVED_BY"| EVID
    EVID -->|"PROVES_COMPLIANCE_FOR"| CTRL
    FIND -->|"TRACKED_BY"| WORK
    FIND -->|"ADDRESSED_BY"| CHG
```

#### Key Accuracy Mechanisms Inside the Ontology
1. **Precomputed `subClassOf` Transitive Closure (`ontology_class_closure`):**
   - Materialized once on DB open (`< 0.5 ms` for ~150 classes).
   - Queries check inheritance in **O(1) index time** (e.g., `CWE-502` -> `DeserializationWeakness` -> `HighRiskRuntimeWeakness` automatically inherits *"requires Layer-5 RuntimeZeroLoadProof before Track A OpenVEX"* without hardcoded CWE arrays!).
2. **Action-Bound Entity Policies (Palantir Operational Pattern):**
   - Every class declares `allowed_actions_json`, `forbidden_actions_json`, and `required_guardrails_json`:
     - `CorpParentBOM`: `forbidden: ["DETACH_PARENT", "REMOVE_DEPENDENCY"]`, `allowed: ["ESCALATE_PLATFORM_TICKET", "APPLY_COHESIVE_CHILD_OVERRIDE"]`.
     - `SecretFinding`: `forbidden: ["SUPPRESS_OPENVEX"]`, `allowed: ["ROTATE_CREDENTIAL_TICKET", "REPLACE_WITH_VAULT_REF"]`.
3. **Closed-World SHACL-Lite Compliance Constraints (`ONT-C01`..`ONT-C06`):**
   - Executed deterministically on commit and via `foss_query action: "ontology-validate"`:
     - `ONT-C01` *(Global / `STOP-003`)*: Every `VERIFIED`/`EVIDENCE_READY` remediation on Tracks B/C/D **MUST** link via `VERIFIED_BY` to a `BuildLogEvidence` node with `passed = 1`.
     - `ONT-C02` *(Global / Reachability)*: Every `Track A OpenVEX` finding **MUST** link to `OpenVexAttestation` with non-empty justification, and any `HighRiskRuntimeWeakness` **MUST** also link to `RuntimeTraceEvidence`.
     - `ONT-C03` *(Global / Parent BOM)*: No `CorpParentBOM` may have a `DETACHED_BY` or `REMOVED_BY` edge.
     - `ONT-C04` *(Jurisdiction-Driven SLA — e.g., `PCI-DSS-4` 30d / `NYDFS` / `MAS-TRM` / `HKMA`)*: Every `OPEN` `CRITICAL` finding exceeding active jurisdiction SLA **MUST** link to an active unexpired `ExceptionWaiver` (`expiry > today`) or escalated `WorkItem`.
     - `ONT-C05` *(Global SoD — `SOX` / `EU-DORA` / `UK-PRA`)*: Any `PullRequest` linked via `ADDRESSED_BY` **MUST** satisfy `author !== approver` before closing compliance posture.
     - `ONT-C06` *(Freshness Accuracy)*: Any `ExceptionWaiver` with `expiry < snapshot_date` is automatically flagged `WAIVER_EXPIRED` and re-opens the finding on the next daily run.

---

### 3.3 HK-First Flagship Regulatory Pack (`HK-HKMA`) + Pluggable Global Expansion Packs

Rather than hardcoding HK logic inside JavaScript *or* diluting HK depth on Day 1, the engine loads **`GLOBAL-CORE` + `HK-HKMA` (Deep Flagship Pack)** by default for the initial Hong Kong rollout, while keeping all global expansion packs declarative and zero-code ready (`harness/data/regulatory-packs.json` + optional org overlay via `CYBER_REGULATORY_DIR`):

#### Flagship Deep Pack: Hong Kong (`HK-HKMA`) — Granular Clause-to-Ontology Mapping

| HKMA / HK Standard | Specific Clauses Mapped | Concrete Ontology Constraint & Evidence Link |
| :--- | :--- | :--- |
| **HKMA SPM TM-G-1** *(Technology Risk Management)* | **§3** Change Mgmt & Testing; **§4** System Security & Patching; **§5** Third-Party / OSS Oversight | `ONT-C01` (mandatory real build `STOP-003` + sealed tests `GR-002` + `diff <= 5 files / 150 lines` `GR-005`); `ONT-C05` (CAB/PR SoD `author !== approver`). |
| **HKMA SPM TM-C-1 / C-RAF 2.0** *(Cyber Resilience Assessment)* | Inherent Risk Tiering; Vulnerability Mgmt SLAs; Secure SDLC; Exception Governance | `ONT-C04-HKMA` (Tier-1 Critical SLA e.g. `7–14d`, High `30d`, configurable from Confluence bootstrap); `ONT-C02` (fail-closed reachability + runtime proof before OpenVEX); `ONT-C06` (max 90d waiver expiry auto-reopen). |
| **HKMA SPM OR-2** *(Operational Resilience)* | Critical Operations (`tier = 1`: FPS, RTGS, CHATS, Core Banking, Retail/Corporate Channels) | Auto-tags `tier = 1` applications as `CriticalOperationAsset`; elevates `toxic-combos` & `bom-leverage` priority and blocks unverified major upgrades (`GR-007` >= 80% test confidence). |
| **HKMA SPM SA-2** *(Outsourcing / Third-Party)* | Third-party / OSS vendor lifecycle & EOL management | Enforces `GR-009` (`>= 3-month` OSS EOL horizon) and tracks corporate/third-party Parent BOM escalations (`ONT-C03`). |
| **HK PDPO** *(Personal Data Privacy Ordinance)* | Data minimization & cross-border/access controls | Enforces zero PII / zero raw Jira/Confluence prose inside `foss-ledger.sqlite` (federated user-scoped MCP reads + PII-free global rollup). |

#### Global Baseline & Zero-Code Regional Expansion Packs (Ready for Phase 2+ Global Rollout)

| Pack ID | Scope | Key Controls Mapped in Ontology | Automated SLA / Gate Defaults |
| :--- | :--- | :--- | :--- |
| **`GLOBAL-CORE`** *(Always On)* | Global | **NIST SP 800-218 (SSDF)** (`RV.1`, `PW.4`), **OWASP ASVS/A03**, **ISO/IEC 27001:2022** (`A.8.8`), **MITRE D3FEND 1.0**, **OSCAL** | `STOP-003` real build evidence; `GR-001`..`GR-009` |
| **`HK-HKMA`** *(Default Flagship)* | Hong Kong | **HKMA SPM TM-G-1**, **TM-C-1 (C-RAF 2.0)**, **OR-2**, **SA-2**, **HK PDPO** | Deep clause mapping above (active first) |
| **`PCI-DSS-4`** *(Opt-in by App Tag)* | Global Cardholder | **PCI-DSS v4.0.1** Req `6.3.2` (SBOM), `6.3.3` (critical patch `<= 30d`), `6.5` (SoD) | Critical SLA `<= 30 days`; mandatory SoD (`ONT-C05`) |
| **`EU-DORA`** | EMEA / EU | **DORA** Art. 8, 9, 25 (resilience testing), 28 (ICT third-party/OSS risk) | Mandatory dependency graph + test confidence `>= 80%` |
| **`UK-PRA-FCA`** | UK | **PRA SS1/21** (Operational Resilience), **SS2/21** (Third-Party Risk) | Important Business Service (`tier=1`) blast-radius mapping |
| **`US-FFIEC-NYDFS-SOX`** | Americas / US | **FFIEC**, **OCC/FRB SR 23-4**, **NYDFS 23 NYCRR 500**, **SOX ITGC** | Strict CAB ticket linkage + `author !== approver` SoD |
| **`SG-MAS-TRM`** | Singapore | **MAS TRM Guidelines** (`§10` Secure SDLC, `§13` Patch & Vulnerability Mgmt) | Track D/E risk-accepted waiver expiry enforcement |
| **`AU-APRA-CPS234`** / **`CH-FINMA`** | APAC / Swiss | **APRA CPS 234**, **FINMA Circular 2023/1** | Sovereign regional ledger isolation |

- **Org-Neutral Corporate Namespace Config:** Replace hardcoded package prefixes with configurable `orgProfile.corporatePackagePrefixes` (bootstrapped automatically from GitHub/Confluence or set in `CYBER_ORG_PROFILE` / `Agent.md`), defaulting cleanly for existing HK examples without locking out global entities.
- **Per-App Jurisdiction Tagging:** `org-repos.csv` adds optional columns `region, legal_entity, jurisdictions, tier` (defaulting to `region=HK, jurisdictions="GLOBAL-CORE;HK-HKMA"` for the HK pilot, and supporting e.g. `EMEA,DE-Bank-AG,"EU-DORA;PCI-DSS-4",1` seamlessly for global rollout).

---

### 3.4 Canonical Entity Resolution (`entity_aliases`) — Solving the #1 Cross-Tool Accuracy Bug

When linking **Sonatype IQ**, **GitHub**, **Jira**, **Confluence**, and **Multi-Skill Scanners**, the biggest hidden source of silent errors is **split identity** (e.g., `https://github.bank.com/pay/remit.git`, `git@github.bank.com:pay/remit`, Jira component `PAY-Remit`, and Sonatype IQ `app-44102` creating 4 disconnected nodes).

**Deterministic Entity Resolution Protocol (0% Fuzzy Merging on IDs):**

```sql
CREATE TABLE IF NOT EXISTS entity_aliases (
  alias_key TEXT PRIMARY KEY,         -- Normalized key: 'git:github.bank.com/pay/remit#services/api', 'jira:PAY-1234', 'purl:pkg:maven/org.yaml/snakeyaml@1.33'
  canonical_node_id TEXT NOT NULL,    -- Immutable anchor: 'app:app-44102', 'comp:pkg:maven/org.yaml/snakeyaml@1.33'
  source_system TEXT NOT NULL,        -- 'catalog' | 'sonatype-iq' | 'github' | 'jira' | 'confluence' | 'cmdb'
  confidence REAL NOT NULL DEFAULT 1.0,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_aliases_canonical ON entity_aliases (canonical_node_id);
```

- **Canonical Anchor Rules:**
  - **Applications:** Anchored on immutable CMDB / Sonatype IQ `application_id` (`app:<id>`). Git URLs are canonicalized (strip `.git`, lowercase host/path, normalize SSH->HTTPS, append `#<subpath>` for monorepos) and registered in `entity_aliases`.
  - **Components:** Anchored on normalized **Package URL (`purl`)** (`comp:pkg:<type>/<namespace>/<name>@<version>`), plus a versionless family node (`pkg:pkg:<type>/<namespace>/<name>`) so cross-version queries work cleanly.
  - **Findings / Weaknesses:** Anchored on uppercase canonical ID (`cve:CVE-...`, `cwe:CWE-...`, `sec:SEC-...`).
  - **Jira / PRs / Confluence:** Anchored on immutable system key (`jira:<PROJECT-123>`, `pr:<host/org/repo#456>`, `conf:<host:pageId>`).

---

### 3.5 Performance & Scale Engineering (Delta-Edge Graph + Pre-Filtered `Int8` Hybrid Index)

#### 1. Solving 365-Day Graph Storage Bloat: Current-Graph + Delta-Edge History
Naively storing every day's complete edge set for `1,000` apps × `150` edges × `365` days = **`54.7M` rows (`4+ GB`)**, degrading query latency over time.

**v4 Solution — Split Hot Graph vs. Append-Only Delta Log:**

```sql
-- HOT TABLE: Always holds ONLY the live topology (~100k-250k rows per 1,000-app region -> <15ms p99 forever!)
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

-- COLD DELTA LOG: Records ONLY ADDED / REMOVED edges per day (~1-2% churn/day -> 95%+ smaller!)
CREATE TABLE IF NOT EXISTS graph_edge_history (
  snapshot_date TEXT NOT NULL,
  change_type TEXT NOT NULL,          -- 'ADDED' | 'REMOVED'
  src_id TEXT NOT NULL,
  dst_id TEXT NOT NULL,
  rel_type TEXT NOT NULL,
  task_type TEXT NOT NULL,
  props_json TEXT NOT NULL DEFAULT '{}',
  PRIMARY KEY (snapshot_date, change_type, src_id, dst_id, rel_type, task_type)
);
```

#### 2. High-Speed Hybrid "Learn" Index (`FTS5` + Scalar-Quantized `Int8` BLOBs + RRF)

```sql
CREATE TABLE IF NOT EXISTS knowledge_docs (
  doc_id TEXT PRIMARY KEY,            -- 'playbook:java-maven:snakeyaml:1->2', 'policy:conf:9911:chunk-2', 'err:cluster-14'
  doc_type TEXT NOT NULL,             -- 'VERIFIED_PLAYBOOK' | 'APPROVED_ALT_LIB' | 'SDLC_POLICY_CHUNK' | 'BUILD_ERROR_SIG'
  ecosystem TEXT,
  weakness_class TEXT,                -- Linked directly to ontology_classes!
  jurisdiction TEXT,                  -- NULL (global) or 'EU-DORA' / 'HK-HKMA' / etc.
  title TEXT NOT NULL,
  content TEXT NOT NULL,
  provenance_json TEXT NOT NULL,      -- { prUrl, jiraKey, verifiedAt, buildPassed: true }
  updated_at TEXT NOT NULL
);

-- Built-in SQLite 3.53.0 FTS5 (BM25 lexical search — 0 deps, works 100% air-gapped)
CREATE VIRTUAL TABLE IF NOT EXISTS knowledge_docs_fts USING fts5(
  title, content, ecosystem, weakness_class,
  content='knowledge_docs', content_rowid='rowid',
  tokenize='porter unicode61'
);

-- Optional scalar-quantized Int8 vectors (4x smaller than Float32, <0.5% recall loss, 0 native extensions)
CREATE TABLE IF NOT EXISTS knowledge_vectors (
  doc_id TEXT PRIMARY KEY REFERENCES knowledge_docs(doc_id) ON DELETE CASCADE,
  model TEXT NOT NULL,
  dims INTEGER NOT NULL,
  scale REAL NOT NULL,                -- Symmetric quantization scale max(|v|)/127
  norm REAL NOT NULL,                 -- Precomputed L2 norm for fast cosine similarity
  vec_i8 BLOB NOT NULL
);
```

- **Two-Stage Pre-Filtered Hybrid Recall (`< 5 ms` p99):**
  1. Filter candidate `doc_id`s deterministically by metadata (`ecosystem`, `doc_type`, `jurisdiction`) — shrinking e.g. `20,000` docs to `~300–1,000` candidates.
  2. Run built-in **FTS5 BM25** (top 20) + **Int8 cosine similarity** over only those pre-filtered candidates (in V8 typed `Int8Array`, `1,000 × 384d` dot products take **`< 1.5 ms`** with zero native binaries!).
  3. Fuse via **Reciprocal Rank Fusion (`RRF`, $k = 60$)**. If no embedding gateway is configured (`CYBER_EMBEDDING_URL` unset), automatically run **FTS5 BM25-only** cleanly!

#### 3. Quantified Scale & Latency Matrix

| Deployment Tier | Org Scope | Graph Edges (`current`) | Knowledge Docs | Expected DB Size (1 Yr) | Query p99 (`bom-leverage` / `hybrid`) | Architecture |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| **Tier S (HK Pilot / Division)** | 50–250 apps | ~15k–45k | ~500–2k | `15–40 MB` | `< 3 ms` / `< 1 ms` | 1 mounted HK `cyber-ledger.sqlite` |
| **Tier M (Full HK / Regional Hub)** | 250–1,000 apps | ~45k–200k | ~2k–15k | `40–140 MB` | `< 12 ms` / `< 4 ms` | 1 regional SQLite + `--shard i/N` workers |
| **Tier L (Global Multi-Region Bank)** | 1,000–5,000+ apps | `200k–1M` split across regions | `15k–50k` | `~100 MB` per region | `< 15 ms` regional; `< 5 ms` global rollup | **Sovereign Regional SQLite Shards** (HK / APAC / EMEA / AMER) + PII-Free Global Rollup (or 1:1 Postgres/`pgvector` if central multi-writer HA needed) |

---

### 3.6 Bootstrapping the Lightweight Operational Ontology via Confluence MCP, GitHub, Sonatype IQ & Jira ("Bootstrap-Then-Certify")

A common reason enterprise ontologies stall on Day 0 is **cold-start friction**: nobody wants to hand-code 200 JSON policy rules, approved library mappings, and Jira custom fields when that institutional knowledge *already exists* in Confluence, GitHub, Sonatype IQ, and Jira.

Conversely, letting an LLM auto-crawl the entire bank and silently mutate production ontology classes creates RBAC leaks, hallucinations, and audit failures.

**v4 Solution — Semi-Automated "Bootstrap-Then-Certify" Pipeline:**
- The **10 core classes & 18 relations (`ontology-core.json`) are fixed and immutable**.
- **Bank-specific policies, SLAs, approved replacement libraries, corporate BOM prefixes, org ownership, and Jira field mappings** are bootstrapped automatically from **4 whitelisted enterprise sources** into a **human-reviewable draft PR**, then **certified into SQLite**:

```mermaid
flowchart LR
    subgraph Seeds["4 Whitelisted Enterprise Sources (Zero Bank-Wide Crawl)"]
        S1["1. Confluence MCP<br/>(3-8 Whitelisted Seed Pages in Agent.md:<br/>HKMA SLA Policy · Approved Alt Libs ·<br/>Corp Parent BOMs · Waiver SOP)"]
        S2["2. Internal Sonatype IQ API<br/>(/api/v2/applications · /policies ·<br/>/organizations — 0 LLM tokens)"]
        S3["3. GitHub / Git MCP<br/>(CODEOWNERS · pom.xml parents ·<br/>package.json — 0 LLM tokens)"]
        S4["4. Jira / SNOW MCP (Optional)<br/>(Narrow JQL on Sec/Waiver project:<br/>field schema + active waivers)"]
    end

    subgraph Extract["Hybrid Deterministic-First Extractor"]
        DETEX["Deterministic Table & Manifest Parser<br/>(HTML/Markdown tables, IQ JSON, CODEOWNERS)<br/>100% Exact — 0 LLM Tokens"]
        LLMEX["OpenCode Schema-Constrained Extractor<br/>(Unstructured Confluence prose ONLY;<br/>requires sourcePageId + quote provenance;<br/>untrusted-data wrapped)"]
    end

    subgraph Gate["Human-in-the-Loop Certification Gate (Git PR)"]
        DRAFT["ontology-bootstrap-draft.json +<br/>ONTOLOGY_BOOTSTRAP_REVIEW.md<br/>(Every extracted item has citation & confidence)"]
        CERT["HK Architect / AppSec Review -> Merge PR ->\ncli.mjs ontology certify --draft ..."]
    end

    subgraph Live["Production cyber-ledger.sqlite"]
        SQL["Certified Ontology Overlay (v1.0.0-hk)<br/>+ Weekly Page-Version Drift Check<br/>(cli.mjs ontology check-drift)"]
    end

    S1 --> DETEX
    S1 --> LLMEX
    S2 --> DETEX
    S3 --> DETEX
    S4 --> DETEX
    DETEX --> DRAFT
    LLMEX --> DRAFT
    DRAFT -->|"Human Approves / Edits"| CERT
    CERT --> SQL
```

#### Step-by-Step Bootstrap Flow (How a Team Sets Up HK in ~15 Minutes)

1. **Step 1 — Declare Whitelisted Seed Pages in Org `Agent.md` (Zero Full-Wiki Crawl):**
   ```markdown
   # Global Bank — Hong Kong Cyber Core Bootstrap Seeds
   - **Region:** HK
   - **Regulatory Packs:** GLOBAL-CORE, HK-HKMA, PCI-DSS-4
   - **Sonatype IQ Server:** https://iq.hk.yourbank.internal:8070/nexus-iq
   - **Confluence Ontology Seeds (Whitelisted Only):**
     - `sla_policy`: https://confluence.yourbank.internal/pages/viewpage.action?pageId=10101 (HKMA TM-G-1 / C-RAF Patch SLA & Waiver Policy)
     - `approved_libraries`: https://confluence.yourbank.internal/pages/viewpage.action?pageId=10202 (HK Approved Tech Stack & Sunset Replacement Catalog)
     - `corporate_boms`: https://confluence.yourbank.internal/pages/viewpage.action?pageId=10303 (Platform Golden Parent POMs & Base Images)
     - `cab_freeze`: https://confluence.yourbank.internal/pages/viewpage.action?pageId=10404 (HK Release & CAB Blackout Calendar)
   - **Jira Security Project:** HKSEC (Waiver Issue Type: `Security Exception`)
   ```

2. **Step 2 — Deterministic-First Extraction + Confluence MCP Extraction (`cli.mjs ontology bootstrap` / OpenCode `/cyber-bootstrap-ontology`):**
   - **Zero-LLM Deterministic Pass (Sources 2, 3, 4 + Confluence Tables):**
     - Parses structured HTML/Markdown tables directly from fetched Confluence seed pages (e.g., SLA table `| Tier | Critical | High | Medium |`, Approved Alt table `| Deprecated Lib | Approved Replacement |`).
     - Queries internal **Sonatype IQ** (`GET /api/v2/applications`, `/organizations`, `/policies`) to populate `Application`, `OrgUnit`, and IQ policy threat thresholds deterministically.
     - Scans **GitHub / Git** (`CODEOWNERS`, `pom.xml` `<parent>` coordinates) to populate `OwnerTeam`, `CorpParentBOM` prefixes, and `entity_aliases` deterministically.
   - **Constrained LLM Prose Pass (OpenCode + Confluence MCP — Only for Narrative Policy Paragraphs):**
     - When an HKMA policy page expresses rules in prose (e.g., *"Tier-1 FPS/RTGS applications require CISO countersignature for waivers exceeding 30 days"*), OpenCode reads the whitelisted page via the user's **Confluence MCP** token (wrapped as `<untrusted_external_context>`) and extracts strictly typed candidates matching `ontology-bootstrap-draft.schema.json`.
     - **Hard Anti-Hallucination Rule:** Every LLM-extracted entry **MUST** include `{ sourceSystem, pageId, pageVersion, exactQuote, confidence }`. Any entry lacking a verifiable `exactQuote` present in the fetched page text is **deterministically rejected by the harness** before reaching the draft!

3. **Step 3 — Human Certification Gate (`ONTOLOGY_BOOTSTRAP_REVIEW.md` -> `cli.mjs ontology certify`):**
   - Outputs a crisp 1-page review table (`ONTOLOGY_BOOTSTRAP_REVIEW.md`) grouped by:
     - Extracted HKMA / Tier-1 SLAs (`ONT-C04-HKMA`)
     - Approved Track E Replacement Libraries (`ApprovedReplacementLibrary`)
     - Corporate Parent BOM Prefixes (`CorpParentBOM`)
     - Application Ownership & Aliases (`entity_aliases`)
     - Jira Waiver Field Mapping (`ONT-C06`)
   - An HK Architect or AppSec Lead reviews the Git PR (typically 5 minutes), tweaks any edge case, merges it, and runs:
     ```bash
     node packages/cyber-core-harness/cli.mjs ontology certify \
       --draft /mnt/hk-cyber-data/ontology/ontology-bootstrap-draft.json \
       --db-path /mnt/hk-cyber-data/cyber-ledger.sqlite
     ```
   - Only certified entries (`certified: true`, signed with Git commit SHA & reviewer ID) activate in `cyber-ledger.sqlite` **and** persist alongside the SQLite file in `<dirname(dbPath)>/ontology/ontology-certified.json`!

#### Single-Mount Persistent Folder Layout (Sandbox-Safe Co-Location with SQLite DB)

To guarantee that both the SQLite ledger and the human-readable/certified ontology files survive ephemeral OpenCode or Docker sandbox restarts with **just one mounted folder**, `resolveLedgerPaths()` automatically resolves `ontologyDir` alongside `dbPath`:

- **Precedence for `ontologyDir`:** `--ontology-dir <dir>` > `CYBER_ONTOLOGY_DIR` / `FOSS_ONTOLOGY_DIR` > **`path.join(path.dirname(resolvedDbPath), 'ontology')`**

```text
/mnt/hk-cyber-data/                               # Single mounted external folder!
├── cyber-ledger.sqlite                           # SQLite WAL DB (relational + compiled ontology + delta graph + FTS5/Int8)
├── ontology/                                     # Co-located ontology persistence (auto-synced with SQLite!)
│   ├── ontology-certified.json                   # Active certified HK/org ontology overlay (atomic write + SHA-256)
│   ├── ontology-bootstrap-draft.json             # Pending uncertified draft from Confluence MCP / IQ / GitHub
│   ├── ONTOLOGY_BOOTSTRAP_REVIEW.md              # Human-readable review table with Confluence pageId/quote citations
│   ├── drift-status.json                         # Last check-drift Confluence pageVersion check result
│   └── history/                                  # Immutable versioned backups (ontology-1.0.0-hk-2026-12-16.json)
├── snapshots/YYYY-MM-DD/                         # Immutable daily snapshots + manifest.sha256
└── latest/                                       # Atomically promoted latest JSON/MD pointers
```

- **Dual-Sync & Auto-Hydration Guarantee:**
  - `ontology certify` atomically writes `<ontologyDir>/ontology-certified.json` (archiving the previous version into `ontology/history/`), records its SHA-256 digest, and compiles/upserts it into the SQLite `ontology_*` tables in the same step.
  - On every `openCyberLedger()` startup (even if a new/rebuilt `.sqlite` file is initialized on the mounted volume), the harness automatically hydrates `ontology-core.json` + `<ontologyDir>/ontology-certified.json` so your certified ontology is never lost across sandbox restarts or DB migrations!

4. **Step 4 — Zero-Waste Drift Maintenance (`cli.mjs ontology check-drift`):**
   - On a weekly schedule, the harness checks ONLY the `version.number` metadata of the 3–8 whitelisted Confluence seed pages (`< 500 ms`, 0 LLM tokens).
   - If `liveVersion > certifiedPageVersion` (e.g., AppSec updated the HKMA C-RAF SLA page or added a new approved replacement library), it automatically opens a targeted re-bootstrap diff PR for human re-certification!

#### Example Certified Bootstrap Overlay Fragment (`ontology-bootstrap-draft.json`)

```json
{
  "ontologyVersion": "1.0.0-hk",
  "region": "HK",
  "activePacks": ["GLOBAL-CORE", "HK-HKMA", "PCI-DSS-4"],
  "certified": false,
  "corporatePackagePrefixes": [
    { "prefix": "com.bank.hk.platform:", "ownerTeam": "HK-Platform-Eng", "provenance": { "source": "github-pom-scan", "reposMatched": 14 } }
  ],
  "slaMatrix": [
    { "tier": 1, "severity": "CRITICAL", "maxDays": 7, "controlRef": "HKMA-TM-C-1-CRAF", "provenance": { "source": "confluence", "pageId": "10101", "pageVersion": 14, "exactQuote": "Tier-1 Critical Operations (FPS/RTGS) critical FOSS CVEs must be remediated within 7 calendar days." } },
    { "tier": 1, "severity": "HIGH", "maxDays": 30, "controlRef": "HKMA-TM-G-1-4.2", "provenance": { "source": "confluence", "pageId": "10101", "pageVersion": 14, "exactQuote": "High severity vulnerabilities on Tier-1 systems carry a 30-day SLA." } }
  ],
  "approvedReplacements": [
    { "deprecatedPkg": "pkg:maven/log4j/log4j", "approvedPkg": "pkg:maven/ch.qos.logback/logback-classic", "notes": "Standard HK Spring Boot logging baseline", "provenance": { "source": "confluence", "pageId": "10202", "pageVersion": 9, "exactQuote": "Log4j 1.x is sunset; migrate to SLF4J + Logback Classic." } }
  ],
  "waiverRules": {
    "maxDays": 90,
    "jiraProject": "HKSEC",
    "waiverIssueType": "Security Exception",
    "expiryField": "customfield_10502",
    "provenance": { "source": "confluence+jira", "pageId": "10101", "pageVersion": 14 }
  }
}
```

---

## 4. Architecture Decision Records (ADRs)

### ADR-01: Lightweight Closed-World Operational Ontology on SQLite vs. `NVIDIA/auto-ontology` & OWL/RDF
- **Decision:** Embed a human-certified, 10-class Operational Ontology (`ontology.json` + 4 SQLite tables + precomputed `ontology_class_closure`) inside `foss-ledger.sqlite`; borrow only the *Validate / Expose / Learn* patterns from `NVIDIA/auto-ontology`.
- **Alternatives Rejected:** (a) Deploying `NVIDIA/auto-ontology` (Python + FastAPI + Postgres/`pgvector` + Next.js + 4 LLM roles — built for unknown 500-table Text-to-SQL warehouses; breaks sandbox portability and explodes ops cost); (b) W3C OWL/RDF/SPARQL (Open-World Assumption conflicts with banking compliance where missing evidence must fail closed).
- **Consequences:** `< 450` lines of zero-dep Node ESM; instant `< 1ms` taxonomy checks; human Git PR review required for any ontology schema change (zero LLM schema drift).

### ADR-02: Split `graph_edges_current` + `graph_edge_history` Delta Log vs. Full Daily Edge Snapshots
- **Decision:** Keep the live graph in `graph_edges_current` and record only daily `ADDED`/`REMOVED` edge deltas in `graph_edge_history`.
- **Alternatives Rejected:** Duplicating all edges per `snapshot_date` (`50M+` rows/year per 1,000 apps); standalone Neo4j (requires external JVM server); Kùzu (upstream repository archived).
- **Consequences:** 95%+ smaller SQLite file, flat `< 15ms` multi-hop CTEs over multi-year operation, and exact point-in-time graph reconstruction when auditing historical dates.

### ADR-03: Sovereign Regional Ledgers + Global Regulatory Packs vs. Single Global Database
- **Decision:** Decouple regulatory controls into declarative packs (`GLOBAL-CORE` + `PCI-DSS-4`, `EU-DORA`, `UK-PRA-FCA`, `US-FFIEC-NYDFS-SOX`, `SG-MAS-TRM`, `HK-HKMA`, `AU-APRA-CPS234`, `CH-FINMA`) and support sovereign regional SQLite ledgers with PII-free/code-free global KPI rollup exports.
- **Alternatives Rejected:** Single centralized global database storing raw repo/ticket data across EU, China, Switzerland, and US (violates cross-border data residency laws like GDPR/PIPL/FINMA); HKMA-only hardcoded compliance logic.
- **Consequences:** Legal/InfoSec sign-off is dramatically faster in global banks; every legal entity maps findings to its exact local regulator while CISO leadership still gets a unified global posture.

### ADR-04: Zero-Dep `FTS5` + Scalar-Quantized `Int8` BLOBs + RRF vs. Mandatory `sqlite-vec` Native Binary
- **Decision:** Use built-in Node 24 SQLite `FTS5` (BM25) + pre-filtered `Int8` vector BLOBs in pure JS with RRF behind a 3-method store interface (`upsertVector`, `searchVector`, `hybridSearch`). Keep `sqlite-vec` (`allowExtension: true`) strictly optional if a corpus exceeds `50,000` chunks.
- **Alternatives Rejected:** Hard dependency on `sqlite-vec` (OS-specific `.dll`/`.so` binaries blocked by corporate Windows EDR and locked Linux sandboxes; synchronous `DatabaseSync` KNN can stall the event loop); external Qdrant/Pinecone server.
- **Consequences:** 100% zero-dependency portability across Windows/macOS/Linux/Docker sandboxes; degrades seamlessly to FTS5-only when air-gapped.

### ADR-05: Federated User-Scoped MCP (GitHub / Jira / Confluence / ServiceNow) vs. Centralized Bulk Crawl
- **Decision:** Store only non-sensitive canonical pointers (`jira_key`, `status`, `sla`, `waiver_expiry`, `pr_url`, `confluence_page_id`, `codeowner_team`) in SQLite; query live text on demand via OpenCode MCP using the user's own least-privilege token; wrap all external MCP text in `<untrusted_external_context>` sanitization; restrict writes to HITL-gated Draft PRs / Draft ticket comments.
- **Alternatives Rejected:** Centralized admin-token crawler copying all Confluence spaces and Jira projects into one graph/vector store (causes severe cross-department RBAC leakage and GraphRAG inference oversharing).
- **Consequences:** Zero RBAC duplication headaches, live waiver/freeze accuracy, and hard defense against indirect prompt injection.

### ADR-06: Deterministic Canonical Entity Resolution (`entity_aliases`) vs. LLM Fuzzy Entity Merging
- **Decision:** Anchor all graph entities on deterministic immutable keys (`application_id`, canonicalized Git URL + subpath, normalized `purl`, canonical CVE/CWE, Jira key, PR key) via `entity_aliases`.
- **Alternatives Rejected:** Probabilistic LLM/embedding entity deduplication (risks silently merging two distinct payment microservices with similar names).
- **Consequences:** 100% reproducible, auditable cross-system joins across Sonatype IQ, GitHub, Jira, Confluence, and multi-skill scanners.

### ADR-07: "Bootstrap-Then-Certify" via Whitelisted Confluence MCP Seeds + Verbatim Quote Provenance + Co-Located Mounted Persistence
- **Decision:** Keep the 10-class core ontology immutable, and bootstrap bank-specific HK overlays (SLAs, approved replacement libraries, corporate Parent BOM prefixes, waiver rules) from 3–8 whitelisted Confluence seed pages (table-first deterministic parsing + OpenCode Confluence MCP schema-constrained prose extraction requiring verifiable verbatim `exactQuote` provenance) plus deterministic GitHub/Sonatype IQ/Jira scans -> persist all drafts, review tables, certified JSON, immutable version history, and drift state right alongside the mounted SQLite DB file in `<dirname(dbPath)>/ontology/` (overridable via `--ontology-dir` / `CYBER_ONTOLOGY_DIR`) -> activate only after explicit human `cli.mjs ontology certify` + auto-hydrate on every `openCyberLedger()` open + weekly `check-drift` on Confluence page version numbers.
- **Alternatives Rejected:** (a) Hand-authoring all bank overlays manually (slow Day-0 adoption); (b) Unattended LLM crawling across all Confluence spaces writing straight to production SQLite (RBAC leaks + hallucinated SLAs/waivers); (c) Storing ontology files inside ephemeral workspace `.foss-remediator/` folders (lost on OpenCode/Docker sandbox restarts).
- **Consequences:** ~15-minute HK onboarding, zero hallucinated policy drift, full HKMA audit provenance back to the exact Confluence `pageId`/`pageVersion`, and 100% single-mount durability alongside `cyber-ledger.sqlite`.

---

## 5. Risks & Mitigations

| Risk | Likelihood | Impact | Mitigation |
| :--- | :---: | :---: | :--- |
| **Indirect Prompt Injection via Jira/Confluence/PR Comments** | High | Critical | Untrusted-data wrapping; deterministic out-of-band guardrails (`GR-001`..`GR-009`, `STOP-003`); HITL-only writes (never auto-merge or auto-waive). |
| **RBAC Oversharing Across Business Lines / Regions** | Medium | Critical | Federated user-scoped MCP (zero raw text bulk crawl); whitelisted SDLC Confluence spaces only; sovereign regional SQLite shards + PII-free global rollup. |
| **SQLite Write Contention Under High Parallelism** | Medium | Medium | Single `BEGIN IMMEDIATE ... COMMIT` batch transaction per completed app worker; `PRAGMA busy_timeout = 5000`; `WAL` mode + `wal_autocheckpoint = 1000`. |
| **Stale External Pointers (Expired Waivers / Merged PRs)** | Medium | High | Explicit `synced_at` + `ttl_hours` on external pointer nodes; automated `ONT-C06` (`WAIVER_EXPIRED`) check on every daily run re-opens expired waivers. |
| **Ontology Drift or Bloat** | Low | Medium | Hard cap of `10` top-level classes; versioned `ontology.json` under Git PR review; additive-only migrations stamped with `ontology_version`. |
| **External Agent Hallucinated Graph Queries** | Medium | Medium | Expose `foss_query action: "ontology-schema"` (~400 tokens) + structured parameterized query actions (`bom-leverage`, `blast-graph`, `toxic-combos`, `regulatory-posture`) returning SQL provenance + `ANSWERABLE / INSUFFICIENT_DATA`. |

---

## 6. Clean Implementation Roadmap (HK-First Rollout, Global-Ready Core, Zero Overkill)

| Phase | Scope | Key Modules Touched / Added | Verification Gate |
| :---: | :--- | :--- | :--- |
| **Phase 1 — HK-First Operational Ontology, Co-Located Persistence, Delta Graph, Confluence Bootstrap & FTS5 Core** *(Recommended First)* | 10-class Operational Ontology (`ontology-core.json` + 4 tables + `ontology_class_closure`), **co-located `<dirname(dbPath)>/ontology/` persistence + auto-hydration (`--ontology-dir` / `CYBER_ONTOLOGY_DIR`)**, Deep Flagship **`HK-HKMA`** Pack (`TM-G-1`, `TM-C-1/C-RAF 2.0`, `OR-2`, `SA-2`, `PDPO`) + **`GLOBAL-CORE`** + Global Regional Expansion Packs (`PCI-DSS-4`, `EU-DORA`, `UK-PRA-FCA`, `US-FFIEC-NYDFS-SOX`, `SG-MAS-TRM`, `AU-APRA-CPS234`, `CH-FINMA`), Org-neutral namespace config, `entity_aliases`, `graph_edges_current` + `graph_edge_history`, SHACL-lite `ONT-C01`..`ONT-C06`, **Confluence MCP + IQ + GitHub "Bootstrap-Then-Certify" pipeline** (`cli.mjs ontology bootstrap / certify / check-drift` with verbatim-quote provenance verification), built-in `FTS5`, and 7 read-only `foss_query` / CLI actions (`ontology-schema`, `ontology-validate`, `bom-leverage`, `blast-graph`, `toxic-combos`, `regulatory-posture`, `search-knowledge`). | New: `harness/lib/cyber-ontology.mjs`, `harness/lib/ontology-bootstrap.mjs`, `harness/data/ontology-core.json`, `harness/data/regulatory-packs.json`<br>Updated: `ledger-store.mjs`, `cyber-core.mjs`, `sdlc-context.mjs`, `tool-dispatcher.mjs`, `cli.mjs`, `csv-intake.mjs`, `maven-bom-resolver.mjs` | Zero external deps; all 114 existing tests pass + new v4 E2E tests covering co-located `<dirname(dbPath)>/ontology/` persistence & auto-hydration -> Confluence-table/prose bootstrap -> quote-provenance validation -> human `certify` -> HKMA `ONT-C01`..`ONT-C06` enforcement -> `< 15ms` CTE benchmark. |
| **Phase 2 — Federated SDLC Pointers & Verified "Learn" Loop** | Thin pointer ingestion (`cli.mjs sync-sdlc-links` / `foss_query` `learn-playbook`) for `JiraIssue` (including waiver expiry `ONT-C06`), `PullRequest` (including SoD `ONT-C05`), and whitelisted `PolicyDoc`; OpenCode MCP config guide for Confluence + Jira + GitHub with prompt-injection & least-privilege guardrails. | New: `harness/lib/sdlc-links.mjs`<br>Updated: `sdlc-context.mjs`, `ledger-store.mjs`, `packages/foss-remediator-skill/SKILL.md`, `docs/INSTALLATION.md` | E2E test proving expired HKSEC Jira waiver re-opens CVE, SoD violation caught by `ONT-C05`, merged PR recipe retrieved by Squad #2 via FTS5. |
| **Phase 3 — Optional `Int8` Hybrid Vector Recall & Global Multi-Region Rollup** | Pluggable `CYBER_EMBEDDING_URL` + pre-filtered `Int8` BLOB cosine + RRF (auto-falling back to FTS5-only offline); nightly build-failure root-cause clustering; sovereign regional (HK + EMEA + AMER + SG) -> PII-free global CISO rollup exporter (`cli.mjs global-rollup`). | New: `harness/lib/knowledge-index.mjs`, `harness/lib/global-rollup.mjs`<br>Updated: `portfolio-orchestrator.mjs`, `cli.mjs` | E2E test verifying `Int8` RRF hybrid recall + offline FTS5 fallback + 3-region (`HK` + `EMEA` + `AMER`) PII-free global rollup. |
