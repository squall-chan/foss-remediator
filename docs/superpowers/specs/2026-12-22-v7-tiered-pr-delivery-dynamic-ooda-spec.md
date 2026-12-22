# Design Specification: v6.0–v7.0 3-Tier PR-Ready Delivery, Dynamic OODA Remediation, Activity-Aware Timeouts & Inferential-Computational ROI Architecture

**Date:** 2026-12-22
**Status:** Implemented & Synced with Core Architecture Principles (#1–#14)
**Target Repository:** `d:\Projects\foss-remediator`
**Builds On:**
- [2026-12-11 Core Polyglot Remediator Spec](2026-12-11-foss-remediator-design.md)
- [2026-12-16 Org-Wide Daily Sonatype IQ Ledger Spec](2026-12-16-org-daily-iq-ledger-design.md)
- [2026-12-16 Global v4 Operational Cyber Ontology & Graph Spec](2026-12-16-global-v4-ontology-graph-design.md)

---

## 1. Governing Philosophy: Thoughtworks "Computation First, Inference on Top"

Enterprise FOSS remediation spans two fundamentally different kinds of work: **mechanical deterministic verification** (manifest parsing, registry lookups, ABI diffs, native builds, checksums, Excel/archive packaging) and **high-context semantic judgment** (adapting retired library APIs, authoring repo-specific behavioral tests grounded in downstream return-value usage, diagnosing novel build conflicts, and designing micro-seam replacements for EOL libraries).

Running LLMs on deterministic work wastes tokens, slows throughput, and introduces hallucination risk. Conversely, running static templates or rigid compile-once DAGs on semantic work produces broken PRs and low developer trust. Therefore, every subsystem strictly follows **Architecture Principle #11 (Separation of Inferential vs. Computational)**:

### Inferential vs. Computational ROI Allocation Matrix

| Pipeline Stage / Capability | Execution Mode | Model Tier | Token Cost | Deterministic Sensor / Policy Fence | Implementation Module |
| :--- | :--- | :---: | :---: | :--- | :--- |
| Org catalog intake, IQ REST-first discovery, Multi-Nexus minor ladders, EOL (`>= 3m`), CISA SSVC | **Computational** | Tier 0 | `0` | `GR-009`, `SharedQuarantineRegistry`, 72h cooldown | `sonatype-iq-scanner.mjs`, `nexus-registry.mjs`, `ssvc-prioritizer.mjs` |
| 5-layer reachability, SQLite `code-graph.sqlite`, SCIP import, JFR/eBPF traces, 0-token ABI diff | **Computational** | Tier 0 | `0` | Fail-closed union, `zeroBreakingImpactProven` | `native-reachability.mjs`, `code-graph-sqlite.mjs`, `abi-diff-analyzer.mjs` |
| Track A (OpenVEX), Track B (dead removal), clean Track C (minor/patch), PackageKey lattice | **Computational** | Tier 0 | `0` | Real native build (`STOP-003`), env sanitization, `--ignore-scripts` | `portfolio-orchestrator.mjs`, `exec-async.mjs` |
| Build recovery Pass 2 (FTS5 recipes, Nexus ladder, Stage 0B.5 companions, Stage 0C.1/0C.2 bisect) | **Computational** | Tier 0 | `0` | Manifest snapshot rollback + real build oracle | `build-failure-recovery.mjs` |
| Tier-0.5 built-in & SQLite `verified_codemods` AST migrations + `< 5s` local syntax pre-check | **Computational** | Tier 0 | `0` | `GR-005` (`<= 5` files, `<= 150` lines), `GR-002` test lock | `codemod-executor.mjs`, `codemod-distiller.mjs` |
| Excel `.xlsx` CVE workbooks, Markdown CVE breakdowns, 3-Tier PR packaging, extreme compression, DSSE/CDXA | **Computational** | Tier 0 | `0` | Zip/magic-byte check, SHA-256 manifest, `STOP-003` build status | `excel-exporter.mjs`, `tiered-pr-packager.mjs`, `attestation-emitter.mjs` |
| Tier-1 Watchdog daemon (AIMD damping, storm pause, `401` single-alert, disk drain) | **Computational** | Tier 0 | `0` | `validateControlPlanePatch` hard bounds | `scheduler-watchdog.mjs` |
| Golden-Master wording diff triage, CVE symbol/changelog distillation, governance drafts, selective review (`blastScore > 4`) | **Inferential (Bounded)** | Tier 1 Fast | Low | Numeric/HTTP/schema hard-block fence, `exactQuote` verifier, zero-arithmetic check | `golden-master.mjs`, `cve-symbol-distiller.mjs`, `governance-brief-drafter.mjs` |
| Context-backed LLM test synthesis (`P1`–`P12`, 6-tag comments, ZERO static templates) | **Inferential (Mandatory)** | Tier 2 -> 3 | Medium | `GR-001`, `GR-002`, `GR-010v2`, `P12` mutant kill, 8-check `ci-gate` | `test-generator.mjs`, `test-principles.mjs`, `ci-gate.mjs` |
| Track D retired-method & behavioral code fixes, Layer 3.5 reachability, Track E micro-seam blueprints, Dynamic OODA pivots | **Inferential (Escalate-on-Failure)** | Tier 2 -> 3 | Medium | `validateStrategyPivotDirective`, Nexus Golden Source, `GR-005`/`GR-008`, `ONT-C10` | `impact-analyzer.mjs`, `dynamic-remediation-loop.mjs`, `semantic-reachability.mjs` |
| Cross-repo codemod distillation (Repo `#1` -> SQLite `verified_codemods`), Tier-2 Watchdog anomalies, novel BOM conflicts | **Inferential (Rare High-Leverage)** | Tier 3 Frontier | Amortized `0` across `#2..#N` | Pre-patch replay equivalence sensor, closed-loop auto-revert | `codemod-distiller.mjs`, `inference-router.mjs`, `scheduler-watchdog.mjs` |

---

## 2. Rich Track D/E LLM Context, Retired-Method Fixes & Confluence Architecture

Every Track D major upgrade and Track E no-fix/EOL analysis feeds a 3-zone KV-cache-friendly context packet (`buildTestSynthesisContext()` + `buildTrackDRemediationPacket()`) carrying explicit `modelRouting` (`selectModelForTask`) and `staticPrefixHash`:

1. **Line-Numbered Surrounding Repo Code (`±12` lines with `>>>` call-site marker):** Exact invoked library methods, argument expressions/option keys, and downstream **return-value consumers & caller contracts**.
2. **Full CVE & Reachability Context:** CVSS, CWE, KEV, EPSS, Sonatype IQ policy/report URL, vulnerable symbols, and 5-layer reachability paths.
3. **All Library Major-Upgrade Failure Modes & Retired-Method Diagnostics (`detectRetiredOrChangedMethodImpacts`):** Combines curated method-retirement migrations (e.g., SnakeYAML `new Constructor(Class)` -> `new Constructor(Class, new LoaderOptions())`, `javax.* -> jakarta.*`, Werkzeug `url_quote`, Marked v4->v12 renderer signature, Mistune v0->v3 `create_markdown`), 0-token ABI diffs (`abi-diff-analyzer.mjs`), and live compiler/runtime error patterns (`no suitable constructor found`, `cannot find symbol`, `NoSuchMethodError`, `AttributeError`, `TypeError`) so the LLM generates concrete fixes for retired/changed methods alongside tests.
4. **Repo-Specific Confluence Architecture & `Agent.md` Directives:** Embedded via `sdlcContext` so adaptations respect service latency budgets, protocol invariants, and architectural constraints (while keeping **Internal Nexus** as the Golden Source of Truth for `ApprovedReplacementLibrary`).
5. **Zero Static Templates (`Principle #10` / `GR-010v2`):** All tests are synthesized by LLM under `P1`–`P12` with 6-tag structured developer comments (`CVE`, `Call-Site`, `Return-Contract`, `Failure-Mode`, `Principles`, `Rationale`) audited by `auditStructuredTestComments()`.

---

## 3. Dynamic Feedback-Aware OODA Loop & Generous Activity-Aware Build Timeouts

### 3.1 Dynamic Fixing-Tiering OODA Loop (`dynamic-remediation-loop.mjs`)
- Wired into `runAppBuildAndPatchPhase()` whenever `enableDynamicOodaLoop` or `architectCallback` is active.
- Always executes **Pass 1** (initial native build) and **Pass 2** (0-token deterministic recovery: FTS5 recipes, Nexus minor ladder, Stage 0B.5 companions, Stage 0C bisection) at **`0` LLM tokens** first.
- On unresolved failures, feeds live build output, retired-method impacts, Confluence context, and **`FIXING_TIER_PRIORITY`** (`TIER_1_QUICK_WINS -> TIER_2_TRACK_D_MAJOR -> TIER_3_TRACK_E_NOFIX_EOL`) to `@foss-remediation-architect`, supporting **`PIVOT_EXTEND_BUILD_TIMEOUT`** alongside companion alignment, batch splitting, track escalation, codemod/adapter fixes, and live portfolio DAG mutation.
- Propagates `updatedTargetVersions` and isolated `breakingCveIds` / `escalatedTrackDCves` cleanly back onto portfolio `plannedWorkItems` and `preliminaryCves`.

### 3.2 Generous Ecosystem-Aware & Activity-Aware Build Timeouts (`exec-async.mjs`)
Slow enterprise repos must NEVER be misclassified as build failures due to tight default timeouts:
- **Generous Defaults (`DEFAULT_BUILD_TIMEOUTS_MS`):** `1,200,000ms` (20m) for `java-maven`/`java-gradle`/`rust-cargo`, `900,000ms` (15m) for `node-npm`/`python-pip`/`dotnet-nuget`/`go-mod`/generic, `1,800,000ms` (30m) portfolio app budget, scaling automatically via `resolveAdaptiveBuildTimeoutMs()` with `moduleCount`, `repoFileCount`, and `historicalDurationMs * 2.5` up to a `3,600,000ms` (60m) hard ceiling.
- **Activity-Aware Rolling Extension (`spawnAsync`):** Live stdout/stderr build output continuously resets `idleTimeoutMs` up to `maxTimeoutMs` (`extendedByActivity: true`), while silent hung builds still abort cleanly at `idleTimeoutMs` and Nexus `403` / `401` lines still trigger `< 2s` streaming early-abort.

---

## 4. 3-Tier PR-Ready Delivery under `/workspace/{repoSlug}`, Excel `.xlsx` & Extreme Compression

### 4.1 Directory Structure & Strict Tier Isolation (`tiered-pr-packager.mjs`)

```text
/workspace/{repoSlug}/
├── REPO_TIERED_REMEDIATION_GUIDE.md          (Master guide + full CVE ID Breakdown table)
├── {repoSlug}-cve-breakdown.xlsx             (5-sheet zero-dep OOXML Excel workbook)
├── manifest.sha256                           (SHA-256 of every file before compression)
├── tier-1-quick-wins/
│   ├── TIER_1_QUICK_WINS_REPORT.md           (OUTSIDE pr-package/: FQN | Type | Upgrade | Change table)
│   ├── tier-1-build.log                      (Isolated Tier 1 build log)
│   ├── tier-1-manifest.json
│   └── pr-package/                           (ONLY Tier 1: Dead removals + Minor/Patch + OpenVEX + organized tests)
├── tier-2-track-d-major/
│   ├── TIER_2_TRACK_D_MAJOR_REPORT.md        (OUTSIDE pr-package/: Tier 1 + Major upgrades, call-site lines, failure modes, retired methods, Confluence arch)
│   ├── tier-2-build.log                      (Isolated Tier 2 build log)
│   ├── tier-2-llm-context.json               (Packets, automation ROI summary, syntax precheck, comment audit)
│   └── pr-package/                           (ALL Tier 1 fixes + Tier 2 Major fixes & retired-method adaptations + organized tests)
└── tier-3-track-e-nofix-eol/
    ├── TIER_3_TRACK_E_NOFIX_EOL_REPORT.md    (OUTSIDE pr-package/: Tier 1 + Remove/Replace analysis — EXCLUDES Tier 2!)
    ├── tier-3-build.log                      (Isolated Tier 3 build log)
    ├── tier-3-strategy.json                  (Strategies, virtual patches, MCP GR-008 elicitation)
    └── pr-package/                           (ALL Tier 1 fixes + Tier 3 virtual patches/seam tests — ZERO Tier 2 files!)
```

- **Strict Inheritance Rules:** Tier 2 includes ALL Tier 1 fixes + Track D; Tier 3 includes ALL Tier 1 fixes and **strictly excludes Tier 2** so major upgrades and no-fix/EOL replacements can be reviewed and merged independently.
- **Computation-First Tier 2 Execution:** Checks 0-token built-in & SQLite `verified_codemods` first before escalating remaining Track D items to optional `trackDRemediatorCallback` (guarded by `GR-005` `<= 5`-file fence, `GR-002` test protection, and `< 5s` `runFastLocalSyntaxPrecheck`).
- **Fail-Closed `STOP-003` & `Principle #10` Transparency:** Unexecuted builds on non-empty tiers report `BUILD_NOT_EXECUTED_UNVERIFIED` (`passed: false`); empty test sets on non-empty Tier 2/3 explicitly report `TEST_SYNTHESIS_PENDING_LLM` rather than ever emitting static templates.
- **Non-Blocking Extreme Compression + Cleanup:** `compressRepoBundleExtremeAsync()` compresses `/workspace/{repoSlug}` via `tar.xz -9e` -> `tar.zst --ultra -22` -> async Node `tar.gz level 9`, verifies archive magic bytes and writes `{repoSlug}.archive.sha256`, then deletes the original uncompressed directory (`originalRemoved: true`) without blocking the Node.js event loop.

### 4.2 Zero-Dependency Excel `.xlsx` Workbooks & Senior Data-Centric Executive Summary
- **`excel-exporter.mjs`:** Pure Node `node:zlib` OOXML `.xlsx` generator with frozen header rows and auto-filters:
  - Per-repo `{repoSlug}-cve-breakdown.xlsx`: 5 sheets (`Summary`, `CVE ID Breakdown`, `Tier 1 Quick Wins`, `Tier 2 Track D Major`, `Tier 3 Track E No-Fix EOL`).
  - Portfolio `EXECUTIVE_CVE_BREAKDOWN.xlsx`: 4 sheets (`Executive Scorecard`, `Tier Delivery Breakdown`, `Application Scorecard`, `Portfolio CVE ID Breakdown`).
- **`EXECUTIVE_PORTFOLIO_SUMMARY.md`:** Senior-oriented, concise, data-centric layout leading with **Executive KPI Scorecard**, **3-Tier PR-Ready Delivery Split**, **Multi-Run Burn-Down Trend + Mermaid `xychart-beta`**, **Top-30 Portfolio CVE ID Breakdown**, and direct links to **`EXECUTIVE_CVE_BREAKDOWN.xlsx`**.
