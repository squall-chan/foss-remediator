# Hybrid Executive Dashboard & SQLite Schema Auto-Reconciler Implementation Plan

> **For agentic workers:** Native execution in-session with strict TDD verification per task.

**Goal:** Build a zero-dependency Hybrid Executive Dashboard (offline single-file `EXECUTIVE_DASHBOARD.html` + live read-only SQLite HTTP server sharing one UI, showing overall stats cleanly now and activating Value Stream breakdowns automatically once supplemented) backed by a self-healing Computation-First + Bounded-LLM SQLite Schema Auto-Reconciler.

**Architecture:** `sqlite-schema-reconciler.mjs` sits beneath `executive-dashboard.mjs` and `openCyberLedger()`, repairing canonical drift at Tier 0 (`0` tokens), mapping normalized or flat foreign schemas via deterministic synonyms, and escalating unmapped schemas to a read-only DDL-only LLM Policy Fence (`Tier 1 -> Tier 2`) with fingerprint caching. `executive-dashboard.mjs` renders one editorial zero-CDN HTML/SVG UI for both static export and live `node:http` serving.

**Tech Stack:** Node.js ESM (`node:sqlite`, `node:http`, `node:crypto`, `node:fs`), zero external npm runtime dependencies, inline SVG charts.

**Spec:** [2026-12-22-executive-dashboard-and-schema-reconciler-design.md](../specs/2026-12-22-executive-dashboard-and-schema-reconciler-design.md)

## Global Constraints
- Zero external runtime dependencies and zero CDN assets (works 100% air-gapped via `file://`).
- Never guess or invent `value_stream` labels when omitted (`value_stream = NULL` until explicitly provided or supplemented via `--value-stream-map` / `dashboard map-value-streams`).
- `dashboard serve`, `dashboard export`, `dashboard schema-check`, and `query value-streams` ALWAYS open SQLite `{ readOnly: true }`; LLM reconciliation plans are strictly read-only projections (zero DDL/DML, zero row data sent to LLMs).
- Keep `FOSS_TOOL_SCHEMAS.length === 10`, `packages/foss-remediator-skill/SKILL.md <= 4,000 B`, and zero proprietary terms inside external skills.

## Review Focus
1. Read-only mounted DB + read-only parent directory -> cache falls back cleanly to `os.tmpdir()` + memory without throwing `EROFS`/`EACCES`.
2. Legacy v1 `foss-ledger.sqlite` missing `value_stream`, `ssvc_decision`, `effort_tier`, `iq_report_url`, `llm_tokens_total` -> dashboard renders cleanly with `0` errors and `schemaHealth` telemetry.
3. Flat 1-table partner SQLite (`vulnerabilities(svc_name, cve_code, sev_grade, is_done, scan_dt)`) with custom column names -> Tier 1->2 LLM reconciles via DDL-only packet, policy fence blocks `DROP`/hallucinated columns, caches by fingerprint, and synthesizes app/KPI/trend stats.
4. Portfolio with `0` `value_stream` entries -> dashboard displays clean Overall Stats without guessed Value Stream rows; supplementing `--value-stream-map` activates the Value Stream leaderboard immediately.
5. Embedded JSON containing `</script>` or HTML `<img onerror=...>` in CVE/app titles -> safely escaped in static HTML with zero XSS execution.

---

### Task 1: Self-Healing SQLite Schema Auto-Reconciler (`sqlite-schema-reconciler.mjs`, `inference-router.mjs`)
- Register `schema_reconciliation: MODEL_TIERS.TIER_1_FAST` in `harness/lib/inference-router.mjs`.
- Create `harness/lib/sqlite-schema-reconciler.mjs` exporting `CANONICAL_LEDGER_SCHEMA`, `ALLOWED_TRANSFORMS`, `introspectSqliteSchema`, `repairCanonicalSchemaDriftSync`, `buildDeterministicReconciliationPlan`, `buildSchemaReconciliationPacket`, `validateSchemaReconciliationPlan`, `compileReconciledSelectSql`, `reconcileSqliteSchema`, `executeWithSchemaReconciliation`, and `readReconciledLedgerSnapshot`.

### Task 2: Optional `value_stream` Column, Supplementation & SQLite View (`csv-intake.mjs`, `ledger-store.mjs`)
- Parse explicit `value_stream` / `valueStream` / `value-stream` in `csv-intake.mjs` (strictly `null` when absent — zero guessing).
- Add `applications.value_stream`, `v_value_stream_status`, `updateApplicationValueStreams()`, `queryValueStreamStatus()`, and synchronous Tier-0 drift healing in `ledger-store.mjs` (`PRAGMA user_version = 11`).

### Task 3: Hybrid Executive Dashboard Engine (`executive-dashboard.mjs`)
- Create `harness/lib/executive-dashboard.mjs` exporting `DEFAULT_RAG_THRESHOLDS`, `computeRagStatus`, `parseValueStreamMapFile`, `buildExecutiveDashboardData`, `buildExecutiveDashboardDataFromPortfolio`, `renderExecutiveDashboardHtml`, `exportExecutiveDashboardHtml`, and `startExecutiveDashboardServer`.
- Editorial institutional UI with zero CDN dependencies, Light/Dark boardroom toggle, inline interactive SVG charts (Burn-Down, 3-Tier Delivery, 3–7d Velocity), adaptive Value Stream section (hidden/readiness banner until supplemented; full RAG leaderboard + stream filter pills once populated), Application/CVE drill-down with search/filters/IQ links, CSV export, `@media print`, and Schema Health indicator.

### Task 4: CLI, MCP, Auto-Export & Docs Sync (`cli.mjs`, `tool-dispatcher.mjs`, `portfolio-orchestrator.mjs`, `cyber-core.mjs`, `ARCHITECTURE.md`, `README.md`, `cli-and-portfolio-guide.md`)
- Wire `cli.mjs dashboard export|serve|schema-check|map-value-streams` and `cli.mjs query value-streams`.
- Wire `foss_query` actions `value-streams`, `schema-reconcile-packet`, `apply-schema-reconciliation` in `tool-dispatcher.mjs` (core-only / hidden under `thin-skill`, preserving 10 tool schemas).
- Auto-export `EXECUTIVE_DASHBOARD.html` in `writeExecutivePortfolioSummary()` and `runDailyCyberOrgScan()`.
- Sync `docs/ARCHITECTURE.md`, `README.md`, and `packages/foss-remediator-skill/references/cli-and-portfolio-guide.md`.

### Task 5: Comprehensive Verification Suite & Live HTTP Smoke Test (`v8-executive-dashboard-and-schema-reconciler.test.mjs`)
- Test all 5 Review Focus failure modes + live `node:http` server probe + `npm run build:packages` (0 IP leaks) + full `npm test` (100% PASS).
