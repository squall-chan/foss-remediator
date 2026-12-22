# Design Document: Hybrid Executive Remediation Dashboard & Self-Healing SQLite Schema Auto-Reconciler

**Date:** 2026-12-22
**Status:** Approved (User Direction: Do NOT guess value streams or RAG thresholds — show factual stats cleanly now; support optional `value_stream` supplementation and senior-aligned `--rag-policy` later)
**Target Repository:** `d:\Projects\foss-remediator`
**Depends On:** [v6–v7 Spec](2026-12-22-v7-tiered-pr-delivery-dynamic-ooda-spec.md), [Architecture Principles](../../ARCHITECTURE.md)

---

## 1. Intent and Why

Senior engineering and security leaders need an immediate, unambiguous visual view of **overall portfolio security posture** and **value-stream-level remediation status** — without opening Markdown tables or raw spreadsheets. At the same time, the underlying SQLite data layer (`foss-ledger.sqlite` or legacy/partner SQLite databases mounted in sandboxed runners) inevitably encounters schema drift over time (`no such column`, `no such table`, legacy v1–v8 ledgers, or differently named columns like `business_line` / `lob` vs. `value_stream`).

This design delivers two tightly integrated capabilities that remain 100% aligned with **zero external runtime dependencies**, **strict private-core IP boundaries**, and **Thoughtworks' "Computation First, Inference on Top"**:

1. **Hybrid Senior Executive Dashboard (`harness/lib/executive-dashboard.mjs`):** One shared zero-dependency web UI that works seamlessly in **both** delivery modes:
   - **Offline Static Export (`cli.mjs dashboard export` + automatic generation at the end of `daily-run` / `portfolio-run`):** Emits a single self-contained `EXECUTIVE_DASHBOARD.html` that opens cleanly via `file://`, email attachment, SharePoint, or Confluence in air-gapped banking environments.
   - **Live SQLite HTTP Server (`cli.mjs dashboard serve`):** Zero-dependency Node `node:http` server serving the exact same UI backed by live read-only REST APIs over `foss-ledger.sqlite` (WAL mode) with historical snapshot date switching, drill-down queries, and live schema health telemetry.
2. **Self-Healing SQLite Schema Auto-Reconciler (`harness/lib/sqlite-schema-reconciler.mjs`):** A 2-tier computational-first + bounded-LLM-reasoning reconciliation layer sitting beneath `openCyberLedger()` and dashboard/query readers that automatically detects, migrates (when writable), projects/aliases (when read-only or foreign schema), and recovers from `no such column` / `no such table` / schema mismatch errors — with hard deterministic SQL safety fences and a fingerprint-cached `0`-token flywheel.

---

## 2. Goals, Non-Goals, and Anti-Goals

### Goals
1. **Overall & Value-Stream Executive Visibility:** Give seniors instant at-a-glance status across the whole organization AND per **Value Stream** (`Value Stream -> Owner Team/Squad -> Application -> CVE`), including RAG health, Scan Coverage %, Critical/High/KEV posture + Day-over-Day delta, 3-Tier PR-Ready Delivery Split (Tier 1 Quick Wins / Tier 2 Major Upgrades / Tier 3 No-Fix & EOL), 3–7 Day Fix Velocity Forecast, Active Blockers, Multi-Day Burn-Down Trend, and Harness Performance/Token ROI.
2. **First-Class Optional `value_stream` Modeling (Zero Guessing — Supplementable Later):** Add optional `applications.value_stream` in `ledger-store.mjs` (`NULL` when not provided) and parse explicit `value_stream` / `valueStream` / `value-stream` in `csv-intake.mjs`. **Never guess or synthesize value stream names** when omitted: when `value_stream` is not yet supplemented, show overall portfolio stats cleanly (without fake value stream cards) and display a subtle readiness banner; once `value_stream` is populated in SQLite, catalog CSV, or overlaid via `--value-stream-map <csv|json>`, the Value Stream status leaderboard, per-stream stacked charts, and interactive stream filter pills activate automatically (with any still-unmapped apps explicitly labeled `Unassigned`).
3. **Zero External Dependencies / Air-Gapped Ready:** Zero CDN fonts, zero CDN JS chart libraries, zero npm runtime dependencies. All charts render as crisp inline interactive SVG; all typography uses an intentional editorial/financial system font stack; light/dark boardroom themes and `@media print` board-pack export work 100% offline.
4. **Computation-First + LLM-Reconciled SQLite Layer:**
   - **Tier 0 (`0` tokens):** Introspect `sqlite_master` + `PRAGMA table_info`, apply idempotent additive `ALTER TABLE ADD COLUMN` / `CREATE TABLE IF NOT EXISTS` on writable DBs, resolve deterministic synonym aliases on read-only/foreign schemas, and catch runtime `no such column` / `no such table` errors via `executeWithSchemaReconciliation()`.
   - **Tier 1 -> Tier 2 (Bounded LLM Reasoning on Top):** Escalate ONLY when unknown/custom schema columns or tables cannot be resolved deterministically — sending **schema DDL metadata ONLY (zero row data / zero PII)** to a typed LLM callback (routed via `inference-router.mjs` `schema_reconciliation` component: Tier 1 Fast -> Tier 2 on retry), enforcing a strict deterministic SQL policy fence, verifying via `EXPLAIN QUERY PLAN` / live dry-run, and caching the verified mapping by `schemaFingerprintSha256` for `0`-token reuse forever.
5. **Private Core IP Boundary Preserved:** Both modules live under `harness/lib/` (private `@hkbank/cyber-core-harness`); external thin skill (`packages/foss-remediator-skill/`) remains pure Markdown `<= 4,000 B` with zero code or proprietary internals.

### Non-Goals
- Multi-user authentication / RBAC / OAuth SSO inside the local `dashboard serve` mode (binds strictly to `127.0.0.1` by default; enterprise reverse proxy handles SSO if hosted centrally).
- Allowing the dashboard UI or schema reconciler to mutate repository files, run builds, drop tables, or execute arbitrary LLM-generated SQL.
- Adding React/Vite/Tailwind build toolchains or third-party charting packages to the zero-dependency Node ESM core harness.

### Anti-Goals (Failure Even If It Works)
- **Raw LLM SQL Execution:** Executing arbitrary SQL strings returned by an LLM without strict AST/whitelist validation (SQL injection / destructive `DROP`/`DELETE`/`ATTACH` risk).
- **Sending Table Rows / PII to the LLM for Schema Reconciliation:** Schema reasoning must ONLY inspect `sqlite_master` DDL, `PRAGMA table_info`, and the failing error message — NEVER application data rows.
- **Broken Offline Experience:** Any broken external script/font fetch or `fetch('/api/...')` error when a senior double-clicks `EXECUTIVE_DASHBOARD.html` directly from disk.
- **Generic "AI Slop" Dashboard Aesthetics:** Cluttered neon purple gradients, unreadable dense tables without hierarchy, or missing Value Stream filtering.

---

## 3. Approaches Considered

| Approach | How It Works | Trade-Offs | Verdict |
| :--- | :--- | :--- | :---: |
| **A. Static Offline HTML Only** | Generate `EXECUTIVE_DASHBOARD.html` at end of run. | Easy to email/share offline, but cannot switch dates live across 90-day SQLite history or query new runs without regenerating. | Too rigid |
| **B. Live Server App Only** | Run `node` HTTP server reading `foss-ledger.sqlite`. | Great interactive exploration, but seniors cannot open a single artifact from Confluence/email or offline review packs. | Too coupled to a running process |
| **C. Hybrid — Same UI, Both Modes *(Selected)*** | One zero-dep HTML/CSS/JS/SVG shell rendered either with embedded JSON (`export`) OR fed by live `/api/*` endpoints (`serve`), both reading through `sqlite-schema-reconciler.mjs`. | Slightly more glue for dual data-source bootstrapping (~50 lines in client JS), but gives 100% parity between offline board packs and live intranet exploration. | **Selected by User** |

---

## 4. Detailed Architecture & Contracts

### 4.1 Optional Value Stream Data Model & RAG Thresholds (`csv-intake.mjs`, `ledger-store.mjs`, `executive-metrics.mjs`)

1. **Catalog Intake (`csv-intake.mjs`):**
   - Accept optional explicit columns `value_stream`, `valueStream`, `value-stream` in CSV/JSON catalogs.
   - Store `app.valueStream = rawValueStream || null` (**NEVER guess** from repo names, `org_unit`, or heuristics when omitted!).
2. **Later Supplementation Without Re-Scanning (`executive-dashboard.mjs` + `cli.mjs`):**
   - Support an optional read-time overlay `--value-stream-map <mapping.csv|json>` (`application_id` or `git_repo_url` -> `value_stream`) on `dashboard export` and `dashboard serve` (zero DB mutation required!), PLUS an explicit writable `cli.mjs dashboard map-value-streams --db-path <sqlite> --map <csv|json>` updater for persisting value stream mappings into `applications.value_stream` later.
3. **SQLite Schema (`ledger-store.mjs` — backward-compatible additive migration):**
   - `ensureColumn(db, 'applications', 'value_stream', 'TEXT')`
   - Persist `value_stream` in `upsertAppResult()` strictly as `null` unless explicitly provided.
   - Create pre-aggregated SQLite view **`v_value_stream_status`** grouping by `NULLIF(TRIM(a.value_stream), '')` and `(snapshot_date, task_type)` (with `hasValueStreamData: boolean` exposed cleanly to the UI so the Value Stream section renders automatically once supplemented and stays cleanly out of the way when not yet populated!).
4. **Zero Guessed RAG Policy (Senior-Aligned Opt-In Only):**
   - **NEVER guess or auto-assign `RED` / `AMBER` / `GREEN` ratings by default.** When no RAG policy is supplied (`DEFAULT_RAG_THRESHOLDS = null`), `computeRagStatus()` returns `{ configured: false, code: 'UNSET', label: 'RAG Pending Alignment' }`, `meta.hasRagPolicy = false`, and the UI hides all RAG badges/columns in favor of pure factual metrics.
   - Once senior leadership agrees on RAG thresholds, supply them explicitly via `--rag-policy <rag-policy.json>` (or `ragThresholds` object) to activate deterministic `RED` / `AMBER` / `GREEN` indicators across the masthead, Value Streams, ecosystems, and apps.

### 4.2 Self-Healing SQLite Schema Auto-Reconciler (`harness/lib/sqlite-schema-reconciler.mjs`)

```mermaid
flowchart TD
    Q["Dashboard / Ledger SQL Read or Open"] --> P0["Tier 0 (0 Tokens): Introspect sqlite_master + PRAGMA table_info"]
    P0 --> KIND{"Canonical foss-ledger schema?"}
    KIND -->|"Canonical + Up-to-Date"| OK["Execute Direct SQL (0ms overhead)"]
    KIND -->|"Canonical + Missing Columns/Views"| RW{"Opened Writable? (openCyberLedger rw)"}
    RW -->|"Yes"| ADD["Tier 0 Additive Auto-Migration (ALTER TABLE ADD COLUMN / CREATE VIEW)"] --> OK
    RW -->|"No (Read-Only dashboard serve/export)"| CACHE
    KIND -->|"Foreign / Partner Schema (Normalized OR Flat 1-Table)"| CACHE{"Fingerprint in Cache? (DB / Sidecar / Tmp)"}
    CACHE -->|"Hit (0 Tokens)"| PROJ["Build Safe Read-Only Aliased Projection (+ Flat GROUP BY Synthesis if 1-Table)"]
    CACHE -->|"Miss"| DET["Tier 0 Deterministic Synonym Mapper (value_stream<-lob/org_unit, finding_id<-cve_id, etc.)"]
    DET -->|"All required fields mapped"| SAVE["Cache Verified Plan by schemaFingerprintSha256"] --> PROJ
    DET -->|"Unmapped custom columns OR runtime no-such-column error"| LLM["Tier 1->2 Bounded LLM Reasoning (DDL Metadata ONLY — 0 Row Data / 0 PII)"]
    LLM --> FENCE["Deterministic Policy Fence: verify source cols exist verbatim, read-only projections ONLY (ZERO DDL/DML), whitelisted transforms + EXPLAIN QUERY PLAN"]
    FENCE -->|"Rejected"| FALLBACK["Safe Typed Fallback Defaults + Schema Health Warning"]
    FENCE -->|"Verified"| SAVE
    PROJ --> OK
```

1. **Read-Only & Foreign-DB Safety Invariant:**
   - **Canonical Detection First:** Before any migration decision, introspect `sqlite_master` to classify the DB as `CANONICAL_LEDGER` (has `applications` + `findings`/`app_snapshots`) vs. `FOREIGN_NORMALIZED` vs. `FOREIGN_FLAT_SINGLE_TABLE`.
   - **Strictly Read-Only Dashboard Reads:** `dashboard serve`, `dashboard export`, `dashboard schema-check`, and `query value-streams` ALWAYS open SQLite with **`{ readOnly: true }`** by default — guaranteeing zero write-lock contention with concurrent `daily-run` writers and zero accidental schema mutations on partner DBs.
   - **Canonical Auto-Migration Scope:** Tier-0 additive migration (`ALTER TABLE ADD COLUMN` / `CREATE VIEW`) runs ONLY inside writable `openCyberLedger(..., { readonly: false })` on canonical ledgers (fixing missing columns even when `PRAGMA user_version` is already current). Foreign/partner DBs are **NEVER mutated with DDL**.
   - **3-Tier Cache Persistence Fallback:** Verified reconciliation plans cache by `schemaFingerprintSha256` in priority order: (a) SQLite `schema_reconciliation_cache` when writable canonical ledger, (b) `<dbPath>.schema-map.json` when the DB directory is writable, (c) `os.tmpdir()/foss-schema-cache/<fingerprint>.json` + in-memory `Map` when both DB and directory are mounted read-only.
2. **Sync/Async Integration Boundary:**
   - `openCyberLedger()` and its existing ~25 query methods remain **100% synchronous** (zero breaking changes to CLI, MCP, or existing tests); `openCyberLedger()` gains synchronous Tier-0 column drift repair on writable opens plus a new `queryValueStreamStatus()` method.
   - `sqlite-schema-reconciler.mjs` exposes both synchronous Tier-0 introspection/projection (`introspectSqliteSchema`, `reconcileSqliteSchemaSync`, `executeWithSchemaReconciliationSync`) AND async Tier 0 -> Tier 1/2 LLM reconciliation (`reconcileSqliteSchema`, `executeWithSchemaReconciliation`) used by `executive-dashboard.mjs`, `dashboard export|serve|schema-check`, and MCP actions.
3. **Supported Foreign Topologies (Both Normalized Multi-Table AND Flat Single-Table):**
   - **Normalized multi-table foreign DBs:** Maps custom table/column names onto canonical `applications`, `app_snapshots`, `findings`, `runs` via safe aliased projections.
   - **Flat single-table partner DBs** (e.g., `vulnerabilities(app_name, lob, cve_id, severity, fixed, scan_date)` with no separate `applications` / `app_snapshots` tables): Allows multiple canonical entities to map onto the same source table (`topology: 'FLAT_SINGLE_TABLE'`) and deterministically synthesizes `applications`, `app_snapshots`, `valueStreams`, `availableDates`, and KPIs via grouped aggregation over the projected `findings` rows!
4. **Bounded Inferential Tier 1 -> Tier 2 Reasoning & Wiring (Matching Repo Two-Step MCP Pattern):**
   - Registers `schema_reconciliation: MODEL_TIERS.TIER_1_FAST` in `harness/lib/inference-router.mjs` (Pass 1 = Tier 1 Fast; Pass 2 or Policy Fence rejection = escalates to Tier 2 Mid).
   - Builds a compact 3-zone KV-cache-friendly **`SCHEMA_RECONCILIATION_PACKET`** containing **ONLY** `sqlite_master` DDL + `PRAGMA table_info` + failing SQL error + unmapped canonical fields (**strictly ZERO table rows / ZERO PII**).
   - **Wired Across All 3 Surfaces (Zero New HTTP LLM Client Needed):**
     - **OpenCode / MCP Two-Step Workflow (`foss_query` — keeps `FOSS_TOOL_SCHEMAS.length === 10` unchanged, core-only / hidden under `thin-skill`):**
       - `foss_query(action: "schema-reconcile-packet")` returns `SCHEMA_RECONCILIATION_PACKET` when unmapped columns/tables exist;
       - `foss_query(action: "apply-schema-reconciliation", plan: {...})` runs the Policy Fence + `EXPLAIN QUERY PLAN` + caches verified plan so `dashboard export|serve` immediately consumes it at `0` tokens!
       - `foss_query(action: "value-streams")` returns live Value Stream status rollups.
     - **CLI (`--schema-map <plan.json>`):** `dashboard export|serve|schema-check` accept a pre-verified or LLM-produced plan file cleanly.
     - **Programmatic JS (`schemaReasonerCallback`):** Automated runners and tests can inject an `async (packet) => plan` callback directly into `reconcileSqliteSchema()` / `buildExecutiveDashboardData()`.
   - **Hard Deterministic Policy Fence (`validateSchemaReconciliationPlan`):**
     - LLM plans are **STRICTLY read-only projection plans** (`topology`, `tableMappings`, `columnMappings` — **NO `additiveColumns` or DDL allowed from LLMs**!).
     - Verifies every `sourceTable` and `sourceColumn` exists **verbatim** in `PRAGMA table_info` (zero hallucinated columns).
     - Whitelists `transform` strictly to enum operations: `'IDENTITY'`, `'UPPER'`, `'LOWER'`, `'TRIM'`, `'CAST_INT'`, `'CAST_REAL'`, `'CAST_TEXT'`, `'BOOL_INT'`, `'COALESCE_DEFAULT'` — **zero arbitrary SQL expressions accepted**.
     - Validates identifiers with `/^[a-zA-Z_][a-zA-Z0-9_]*$/`, blocks all DDL/DML keywords (`DROP`, `DELETE`, `UPDATE`, `INSERT`, `ATTACH`, `DETACH`, `PRAGMA`, `;`, `--`, `/*`), and dry-runs every generated query with `db.prepare('EXPLAIN QUERY PLAN ' + sql)` before caching `verified: true`.

### 4.3 Hybrid Executive Dashboard UI & Dual Delivery (`harness/lib/executive-dashboard.mjs`)

#### Visual & Layout Wireframe (Institutional Financial Editorial Design)
```text
┌──────────────────────────────────────────────────────────────────────────────┐
│ DEEP SLATE HEADER BAND (#0F1E2E)                                             │
│ FOSS Remediation Executive Command          [Date: 2026-12-22 ▾] [Light/Dark]│
│ Overall Status: ● AMBER  |  12 Value Streams  |  Schema: Reconciled (0-tok)  │
│                                             [Export CSV] [Print Board Pack]  │
├──────────────────────────────────────────────────────────────────────────────┤
│ [All Value Streams] [HK Payments ●RED] [Wealth ●AMBER] [Core Banking ●GREEN] │
├──────────────┬──────────────┬──────────────┬──────────────┬──────────────────┤
│ COVERAGE     │ CRITICAL/HI  │ 3-TIER SPLIT │ 3–7d FIXABLE │ HARNESS ROI      │
│ 42/42 (100%) │ 14 (3 KEV)   │ T1: 68%      │ 3d: 29 CVEs  │ 88% Zero-Token   │
│ Build: 95.2% │ Δ -4 vs T-1  │ T2: 22% T3:10│ 7d: 41 CVEs  │ Cost: $0.42/run  │
├──────────────────────────────────────┬───────────────────────────────────────┤
│ VALUE STREAM STATUS LEADERBOARD      │ PORTFOLIO BURN-DOWN TREND (SVG)       │
│ (Sortable by RAG / Critical / Clear) │ Open Crit/High vs Cleared (14–30d)    │
│ • HK Payments   RED   C:4 H:5  62%   │   ╱╲___                               │
│ • Wealth Tech   AMBER C:0 H:3  81%   │  ╱     ╲___  (interactive hover)      │
│ • Trade Finance GREEN C:0 H:0 100%   │ ╱          ╲___                       │
├──────────────────────────────────────┼───────────────────────────────────────┤
│ 3-TIER DELIVERY BY VALUE STREAM (SVG)│ 3–7 DAY FIX VELOCITY & TOP BLOCKERS   │
│ Stacked bars: Tier 1 | Tier 2 | T3   │ [3-Day | 7-Day] toggle + Blocker pills│
├──────────────────────────────────────┴───────────────────────────────────────┤
│ APPLICATION & CVE DRILL-DOWN TABLE (Search / Tier / Sev / KEV / IQ Report)   │
│ App | Value Stream | Ecosystem | Build | C/H/M/L | T1/T2/T3 | Clearance | IQ │
└──────────────────────────────────────────────────────────────────────────────┘
```

#### Both Delivery Modes (100% Shared UI Core)
1. **Unified Payload Builder (`buildExecutiveDashboardData(dbOrPath, opts)`):**
   - Opens SQLite via `reconcileSqliteSchema()` (supporting both canonical `foss-ledger.sqlite`, older v1–v8 ledgers, and custom/partner schemas via Tier 0 + optional Tier 1/2 `schemaReasonerCallback`).
   - Also accepts an in-memory portfolio `metrics` + `appResults` object directly so `portfolio-run` / `daily-run` can auto-export `EXECUTIVE_DASHBOARD.html` even without a mounted SQLite DB!
   - Returns `{ meta, schemaHealth, overallKpis, ragStatus, tierSplit, fixForecast, valueStreams, trendHistory, blockers, applications, findings, availableDates }`.
2. **Mode 1 — Offline Single-File HTML Export (`exportExecutiveDashboardHtml` / `cli.mjs dashboard export`):**
   - Renders complete HTML + CSS + inline SVG generator + client interactivity into one standalone file (`EXECUTIVE_DASHBOARD.html`), embedding the JSON payload safely (`</script>` -> `<\/script>`) and setting `data-mode="static"`.
   - Automatically emitted alongside `EXECUTIVE_PORTFOLIO_SUMMARY.md` and `EXECUTIVE_CVE_BREAKDOWN.xlsx` during `writeExecutivePortfolioSummary()` and `runDailyCyberOrgScan()`.
3. **Mode 2 — Live SQLite HTTP Server (`startExecutiveDashboardServer` / `cli.mjs dashboard serve`):**
   - Zero-dependency `node:http` server bound to `127.0.0.1` by default (`--host`, `--port 8787`, `--db-path`).
   - Serves:
     - `GET /` -> Exact same UI shell (`data-mode="live"`), hydrating from `/api/dashboard`
     - `GET /api/dashboard?date=YYYY-MM-DD&valueStream=...&taskType=...` -> Live reconciled JSON payload
     - `GET /api/value-streams?date=YYYY-MM-DD` -> Value-stream summary rollup
     - `GET /api/dates` -> All available snapshot dates in SQLite
     - `GET /api/apps/:appId?date=YYYY-MM-DD` -> Application + CVE detail drill-down
     - `GET /api/schema-health` -> Live SQLite schema introspection, reconciliation method (`CANONICAL` / `TIER0_AUTO_MIGRATED` / `TIER0_ALIAS_MAPPED` / `LLM_RECONCILED` / `FALLBACK_DEFAULTS`), cached fingerprint, and warnings
   - Sets strict security headers (`Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, `Cache-Control: no-store` on APIs).

### 4.4 CLI & MCP Surface
- `node harness/cli.mjs dashboard export --db-path <sqlite> --out <path> [--date YYYY-MM-DD] [--value-stream <name>] [--value-stream-map <csv|json>] [--schema-map <plan.json>]`
- `node harness/cli.mjs dashboard serve --db-path <sqlite> [--port 8787] [--host 127.0.0.1] [--value-stream-map <csv|json>] [--schema-map <plan.json>]`
- `node harness/cli.mjs dashboard map-value-streams --db-path <sqlite> --map <csv|json>` (supplements `applications.value_stream` later without re-scanning)
- `node harness/cli.mjs dashboard schema-check --db-path <sqlite> [--schema-map <plan.json>]` (inspects & reconciles schema health cleanly; prints `SCHEMA_RECONCILIATION_PACKET` if unmapped fields need LLM reasoning)
- `node harness/cli.mjs query value-streams --db-path <sqlite> [--date YYYY-MM-DD] [--format markdown]` (read-only CLI rollup)
- **MCP (`foss_query`, core-only / hidden under `thin-skill`, preserving `FOSS_TOOL_SCHEMAS.length === 10`):**
  - `value-streams`
  - `schema-reconcile-packet`
  - `apply-schema-reconciliation`

---

## 5. Calls Made by the Architect (Approved / Confirmed)

1. **Zero Guessing on Value Streams (User Confirmed):** Keep `value_stream` strictly `NULL` until explicitly provided via catalog CSV, SQLite, or later supplementation (`--value-stream-map` overlay or `dashboard map-value-streams`). When no value stream metadata is present yet, show overall portfolio, ecosystem, 3-tier, and application stats cleanly and activate the Value Stream leaderboard automatically once supplemented.
2. **Strictly Read-Only Dashboard Reads & Zero Foreign-DB DDL:** `dashboard serve`, `dashboard export`, `dashboard schema-check`, and `query value-streams` ALWAYS open SQLite read-only (`{ readOnly: true }`) to avoid WAL write-lock contention with live `daily-run` writers; LLM reconciliation plans are strictly read-only projections (zero `ALTER TABLE` / DDL from LLMs), and verified plans fall back gracefully to `os.tmpdir()/foss-schema-cache/` + in-memory cache when both DB and folder are read-only.
3. **Both Normalized Multi-Table & Flat Single-Table Partner DBs Supported:** The reconciler supports both canonical/normalized schemas AND flat 1-table partner dumps (e.g., `vulnerabilities(app_name, lob, cve_id, severity, fixed, scan_date)`) by synthesizing `applications`, `app_snapshots`, and `valueStreams` via deterministic `GROUP BY`.
4. **Two-Step MCP + Programmatic Callback Wiring (No New Direct LLM HTTP Client):** Matches the repo's established OpenCode/MCP pattern (`schema-reconcile-packet` -> `apply-schema-reconciliation`) plus JS `schemaReasonerCallback` and CLI `--schema-map`, keeping the core zero-dependency and avoiding credential handling inside the read-only dashboard server.
5. **Zero Guessed RAG & Security:** RAG status is **never guessed** (`meta.hasRagPolicy = false` by default) and activates only when senior-aligned thresholds are supplied via `--rag-policy <rag-policy.json>` or `ragThresholds`. `dashboard serve` binds to `127.0.0.1` by default (`--host 0.0.0.0` opt-in); LLM schema packets contain **strictly DDL metadata + `PRAGMA table_info` + failing error** (zero data rows / zero PII).

---

## 6. Left to the Builder

- Exact SVG coordinate layout, responsive breakpoints, keyboard accessibility (`aria-label`, focus states), and print CSS pagination.
- Incremental schema-version bump in `ledger-store.mjs` (`PRAGMA user_version = 11`) plus covering index on `applications(value_stream)`.
- Comprehensive test suite covering: static HTML export + XSS/`</script>` escaping, live HTTP server API endpoints, value-stream rollup math & RAG rules, Tier 0 auto-migration on legacy v1 SQLite, Tier 0 synonym mapping on foreign read-only SQLite, bounded Tier 1->2 LLM schema reconciliation + policy fence blocking `DROP`/`DELETE`/hallucinated columns + fingerprint cache `0`-token reuse, and runtime `no such column` auto-recovery.
