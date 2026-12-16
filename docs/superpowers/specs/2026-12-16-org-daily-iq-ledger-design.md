# Architecture Design v3 — Org-Wide Daily Sonatype IQ Build-Time Discovery, Queryable Snapshot Ledger & Concurrency Hardening

**Date:** 2026-12-16
**Author:** Squall Chen / Architecture Review
**Status:** Proposed Architecture Design (Ready for Review & Implementation)

---

## 1. Architectural Shift: From Static CVE-List Intake to Org-Wide Daily Build-Time IQ Discovery

### Previous Model (v2) vs. Target Model (v3)

| Dimension | Previous Design (v2) | Target Design (v3) |
| :--- | :--- | :--- |
| **Input Inventory** | CI CSV containing `(github_url, cve_id, [sonatype_iq_report])` | Minimal org repo catalog containing **only `(git_repo_url, application_id)`** (plus optional `branch`, `subpath`, `org_unit`, `owner_team`) — **ZERO CVE IDs in input** |
| **Sonatype IQ Server URL** | CLI `--iq-url`, `SONATYPE_IQ_URL`, or parsed from per-row report URL | Provided declaratively in **`Agent.md` / `AGENTS.md`** (org-level or repo-level), with precedence: `--iq-url` > `SONATYPE_IQ_URL` > repo `Agent.md` > org/global `Agent.md` |
| **CVE Discovery Source** | Pre-exported CSV rows (+ optional IQ report enrichment) | **Live build-time Sonatype IQ evaluation** executed inside each language's real build process (`clm-maven-plugin`, `nexus-iq-cli`, Gradle/npm/pip/Go/Rust/.NET/SBOM scan) |
| **Execution Cadence** | Ad-hoc batch CSV runs | **Automated daily organization-wide run** across all repositories (`main` branch default, mandatory real build + best-effort remediation) |
| **Persistence & Queryability** | Flat Markdown + `portfolio-metrics.json` + append-only `portfolio-history.jsonl` | **Structured queryable storage:** SQLite WAL ledger (`foss-ledger.sqlite`) + immutable daily snapshots (`snapshots/YYYY-MM-DD/`) + streamable `findings.ndjson` + atomic `latest/` pointer |
| **Daily Diff & Trend** | Coarse aggregate counts (`totalRemaining`, `critHigh`) | **Finding-level daily diff** (`NEW_DISCLOSURE`, `NEW_DEPENDENCY_COMMIT`, `RESOLVED`, `PERSISTENT` with `ageDays`, `SEVERITY_OR_KEV_ESCALATED`, `BUILD_REGRESSED`) |
| **External App / Agent Access** | Read Markdown/JSON files manually | **Read-only query contract:** `foss_query` MCP tools, `cli.mjs query`, SQLite WAL concurrent readers, and schema-versioned `latest/` + `snapshots/YYYY-MM-DD/` JSON/NDJSON |

> **Backward Compatibility:** Legacy CSV inputs containing `cve_id` remain supported as an opt-in **targeted ad-hoc remediation mode**, while org-wide daily runs use the minimal `(git_repo_url, application_id)` catalog as the primary mode.

---

## 2. Target System Architecture (v3)

```mermaid
flowchart TB
    subgraph OrgInput["1. Minimal Org Inventory & Config (Zero CVE IDs)"]
        CATALOG["Org Repo Catalog CSV / JSON<br/>(git_repo_url, application_id,<br/>optional: branch, subpath, org_unit)"]
        AGENTMD["Org / Repo Agent.md<br/>(sonatype_iq_server_url,<br/>Confluence SDLC, stage=build)<br/>Secrets strictly via Env / Vault"]
    end

    subgraph Orchestrator["2. Daily Org Orchestrator (Event-Driven DAG + Bounded Lanes)"]
        MIRROR["Bare Git Mirror Pool<br/>(Per-Mirror Async Mutex)<br/>git show main:pom.xml -> Remote DAG"]
        DAG["Zero-Barrier Event-Driven DAG<br/>(HEFT Critical-Path Priority)<br/>CPU/RAM Headroom Governor"]
        IQLANE["Dedicated Sonatype IQ Semaphore<br/>(maxIqConcurrency + Per-AppId Lock<br/>+ 429/503 Jitter Backoff)"]
    end

    subgraph Worker["3. Per-Application Isolated Worker (Worker Pool + Process-Tree Timeout)"]
        BUILD["Real Native Build (main -> branch)<br/>Java / Node / Python / Go / Rust / .NET"]
        IQSCAN["Build-Time Sonatype IQ Evaluation<br/>(clm-maven-plugin / nexus-iq-cli /<br/>CycloneDX SBOM REST API)<br/>10s Circuit-Breaker -> OSV Fallback"]
        REMED["5-Track Best-Effort Remediation<br/>+ 5-Layer Reachability + EOL >= 3m<br/>+ Post-Fix Real Build & Optional IQ Re-Eval"]
        GC["Immediate Workspace Pruning<br/>(Keep Bare Mirror + Artifacts Only)"]
    end

    subgraph Storage["4. Structured Queryable Ledger & Immutable Daily Snapshots"]
        SQLITE["foss-ledger.sqlite (WAL Mode)<br/>runs · applications · daily_snapshots<br/>findings · daily_diffs · build_evidence"]
        SNAP["Immutable snapshots/YYYY-MM-DD/<br/>snapshot.json · findings.ndjson<br/>daily-diff.json · DAILY_DIFF_SUMMARY.md"]
        LATEST["Atomic latest/ Pointer<br/>latest/snapshot.json · latest/daily-diff.json<br/>latest/apps/app_id.json"]
    end

    subgraph Consumers["5. External Applications, BI & Other AI Agents"]
        MCPQ["Read-Only MCP Server (foss_query)<br/>get_latest_by_app · query_findings<br/>get_daily_diff · get_trend"]
        BI["Dashboards / DuckDB / Splunk /<br/>ServiceNow / Executive Portals"]
        AGENTS["Downstream Coding / Triage /<br/>Security Operations Agents"]
    end

    CATALOG --> MIRROR
    AGENTMD --> IQSCAN
    MIRROR --> DAG
    DAG --> BUILD
    BUILD --> IQLANE
    IQLANE --> IQSCAN
    IQSCAN --> REMED
    REMED --> GC
    REMED -->|"Streaming Idempotent UPSERT"| SQLITE
    SQLITE -->|"Daily Snapshot & Diff Engine"| SNAP
    SNAP -->|"Atomic Rename"| LATEST
    SQLITE --> MCPQ
    LATEST --> MCPQ
    SNAP --> BI
    MCPQ --> AGENTS
```

---

## 3. Input Contract & `Agent.md` Sonatype IQ Discovery

### 3.1 Minimal Input Schema (Zero CVE IDs)

Input catalog (`org-repos.csv` or `org-repos.json`) identifies repositories and their Sonatype IQ application identities only:

```csv
git_repo_url,application_id,branch,subpath,org_unit,owner_team
https://github.internal/platform/hkbank-parent-bom.git,hkbank-parent-bom,main,,Platform,Core-Platform
https://github.internal/payments/hk-remittance-service.git,hk-remittance-svc,main,,Payments,FPS-Squad
https://github.internal/digital/hk-remittance-portal.git,hk-remittance-web,main,,Channels,Web-Squad
https://github.internal/treasury/hk-fx-monorepo.git,hk-fx-pricer,main,services/pricer,Treasury,FX-Tech
https://github.internal/treasury/hk-fx-monorepo.git,hk-fx-ledger,main,services/ledger,Treasury,FX-Tech
```

- **Primary Key:** `application_id` (not `git_repo_url` alone!), cleanly supporting **monorepos** where one Git repository maps to multiple Sonatype IQ `application_id`s via `subpath`.
- **Default Branch:** Always `main` when `branch` is blank (clean fallback to `master` / remote HEAD for legacy repos).
- **Zero CVE Columns:** `parseOrgCatalog()` never requires `cve_id`; CVEs are discovered dynamically from Sonatype IQ during the build process.

### 3.2 Reading Sonatype IQ Server URL from `Agent.md`

Extend `harness/lib/sdlc-context.mjs` (`extractAgentDirectives`) to parse `Agent.md` / `AGENTS.md` / `.github/copilot-instructions.md` for Sonatype IQ server configuration:

```markdown
## Security & Governance Tools
- **Sonatype IQ Server:** https://iq.hkbank.internal:8070/nexus-iq
- **Sonatype IQ Stage:** build
- **Confluence SDLC:** https://confluence.hkbank.internal/pages/viewpage.action?pageId=104857
```

- **Deterministic Precedence Order:**
  1. Explicit CLI flag `--iq-url <url>`
  2. Environment variable `SONATYPE_IQ_URL`
  3. Repo-level `Agent.md` / `AGENTS.md`
  4. Organization / global `Agent.md` (`~/.config/opencode/AGENTS.md` or `--org-agent-md <path>`)
- **Strict Credential Hygiene (`GR-004`):** `Agent.md` is version-controlled in Git and MUST only contain the server URL, stage (`build` / `develop` / `stage-release`), and optional organization ID—**never** plaintext usernames, passwords, or API tokens. Credentials are injected exclusively via environment variables (`SONATYPE_IQ_USER`, `SONATYPE_IQ_PASSWORD`, or `SONATYPE_IQ_TOKEN`) or secret managers (1Password CLI / Vault / CI secrets). If a secret pattern is detected inside `Agent.md`, emit a security warning and redact from logs/snapshots.

---

## 4. Polyglot Build-Time Sonatype IQ CVE Discovery Strategy

Every language runs its real native build first (satisfying the **NEVER static-only** principle) and executes Sonatype IQ evaluation against the **resolved build outputs / lockfiles** so transitive dependencies, profiles, and BOM-managed versions are 100% accurate.

### 4.1 Language-Adapted Discovery Matrix

| Ecosystem | Native Build Prerequisite | Primary Build-Time Sonatype IQ Invocation | Scan Target / Artifact | Declarative Fallback (if plugin unavailable) |
| :--- | :--- | :--- | :--- | :--- |
| **Java (Maven)** | `mvnw -B test-compile` (or `mvnw -B package -DskipTests=false`) | `mvnw -B com.sonatype.clm:clm-maven-plugin:evaluate -Dclm.serverUrl=<iqUrl> -Dclm.applicationId=<appId> -Dclm.stage=build -Dclm.resultFile=.foss-remediator/iq-eval-result.json` *(or `nexus-iq-cli` on `target/`)* | Resolved Maven reactor + `target/*.jar` / `target/*.war` | `cyclonedx-maven-plugin` -> IQ REST API `/api/v2/scan/applications/<internalId>/sources/foss-remediator` |
| **Java (Gradle)** | `./gradlew test assemble --parallel --build-cache` | `./gradlew iqEvaluate` *(if `com.sonatype.iq` plugin applied)* OR `nexus-iq-cli -i <appId> -s <iqUrl> -t build -r .foss-remediator/iq-eval-result.json build/libs` | Resolved Gradle classpath + `build/libs/*.jar` | `cyclonedxBom` -> IQ SBOM REST API |
| **Node.js / React / TS** | `npm ci` (or `pnpm install --frozen-lockfile`) + `npm test` + `npm run build` | `nexus-iq-cli -i <appId> -s <iqUrl> -t build -r .foss-remediator/iq-eval-result.json package-lock.json` *(or `pnpm-lock.yaml` / `yarn.lock` + `dist/`)* | Exact resolved lockfile + production bundle | `@cyclonedx/cyclonedx-npm` -> IQ SBOM REST API |
| **Python (Flask / FastAPI / Django)** | Isolated `.venv` + `pip install -r requirements.txt` + `pytest -q` | `nexus-iq-cli -i <appId> -s <iqUrl> -t build -r .foss-remediator/iq-eval-result.json .` *(scanning `.venv` / `requirements.txt` / `poetry.lock`)* | Resolved virtual environment / lockfile | `cyclonedx-py` -> IQ SBOM REST API |
| **Go (`go-mod`)** | `go test ./...` + `go build ./...` | `nexus-iq-cli -i <appId> -s <iqUrl> -t build -r .foss-remediator/iq-eval-result.json go.sum` | `go.mod` + `go.sum` + compiled binary | `cyclonedx-gomod` -> IQ SBOM REST API |
| **Rust (`rust-cargo`)** | `cargo test` + `cargo build` | `nexus-iq-cli -i <appId> -s <iqUrl> -t build -r .foss-remediator/iq-eval-result.json Cargo.lock` | `Cargo.lock` + `target/` | `cargo cyclonedx` -> IQ SBOM REST API |
| **.NET (`dotnet-nuget`)** | `dotnet restore` + `dotnet test` | `nexus-iq-cli -i <appId> -s <iqUrl> -t build -r .foss-remediator/iq-eval-result.json .` | `obj/project.assets.json` / `packages.lock.json` / `bin/` | `dotnet CycloneDX` -> IQ SBOM REST API |
| **Ruby / PHP / Custom** | Declarative `commands.test` & `commands.build` from `adapters/registry.json` or `.foss-remediator/ecosystem.json` | `nexus-iq-cli` driven by declarative `iqScan.targets` in `adapters/registry.json` (`Gemfile.lock`, `composer.lock`, etc.) | Lockfile / build output declared in JSON | CycloneDX SBOM -> IQ SBOM REST API |

### 4.2 End-to-End Discovery-to-Remediation Sequence

```mermaid
sequenceDiagram
    participant Sched as Event-Driven DAG
    participant W as App Worker
    participant Build as Native Build Tool
    participant IQSem as IQ Concurrency Semaphore
    participant IQ as Sonatype IQ Server
    participant Store as SQLite Ledger + Daily Snapshot

    Sched->>W: Dispatch (git_repo_url, application_id, branch=main)
    W->>W: Acquire worktree from bare mirror (per-mirror mutex)
    W->>W: Read Agent.md -> resolve sonatype_iq_server_url + SDLC rules
    W->>Build: Baseline native build & test (verifyBuild=true)
    W->>IQSem: Acquire IQ slot + per-application_id lock
    IQSem->>IQ: Run language-adapted IQ evaluation (stage=build)
    IQ-->>W: iq-eval-result.json (reportUrl + policyActions)
    W->>IQ: Fetch /raw + /policy JSON -> extract all CVEs & component purls
    IQSem-->>W: Release IQ slot + per-application_id lock
    Note over W: If IQ unreachable (>10s), circuit-breaker falls back to SBOM + OSV.dev (marked DEGRADED)
    W->>W: 5-Layer Reachability + Multi-Nexus Triage + 5-Track Remediation
    W->>Build: Post-remediation native build & regression test (with evidence)
    opt Post-Fix IQ Re-Scan Enabled
        W->>IQSem: Re-evaluate patched build to confirm IQ policy clearance
    end
    W->>Store: Idempotent UPSERT (snapshot_date, application_id, findings, build_evidence)
    W->>W: Prune temp workspace (keep bare mirror & evidence artifacts)
```

- **Important Detail on `clm-maven-plugin` / `nexus-iq-cli` Fail-Action Exit Codes:** Sonatype IQ returns a non-zero exit code when a policy action is `FAIL` (e.g., CRITICAL CVE found) **even when the scan itself succeeded** and wrote `.foss-remediator/iq-eval-result.json`! The scanner wrapper MUST distinguish **Policy-Fail Exit (`iq-eval-result.json` present -> scan SUCCEEDED, CVEs discovered!)** from **Connectivity/Auth Failure** so policy violations are ingested into remediation instead of aborted as build errors.

---

## 5. Daily Structured Persistence, Snapshots, Diff & Cross-Agent Query Design

### 5.1 Storage Layout (Dual Format: SQLite WAL + Immutable Files)

```text
<DATA_DIR>/
├── foss-ledger.sqlite                 # Primary queryable SQLite database (WAL mode, concurrent readers)
├── schemas/
│   ├── daily-snapshot.v2.schema.json  # Formal JSON Schema for external apps & agents
│   └── daily-diff.v2.schema.json
├── latest/                            # Atomically updated view for external consumers (zero torn reads)
│   ├── snapshot.json                  # Latest org-wide snapshot grouped by application_id
│   ├── daily-diff.json                # Latest Day T vs Day T-1 diff
│   ├── EXECUTIVE_PORTFOLIO_SUMMARY.md
│   └── apps/
│       └── <application_id>.json      # Fast single-app lookup for bots / PR agents / portals
├── snapshots/
│   ├── 2026-12-15/                    # Immutable daily snapshot (YYYY-MM-DD)
│   │   ├── snapshot.json
│   │   ├── findings.ndjson            # 1 JSON line per (date, application_id, cve_id, purl)
│   │   ├── daily-diff.json
│   │   ├── DAILY_DIFF_SUMMARY.md
│   │   └── manifest.sha256            # Integrity checksums for HKMA auditability
│   └── 2026-12-16/
│       ├── snapshot.json
│       ├── findings.ndjson
│       ├── daily-diff.json
│       ├── DAILY_DIFF_SUMMARY.md
│       └── manifest.sha256
├── runs/<runId>/                      # Per-execution operational logs & raw artifacts
│   ├── portfolio-run.log
│   ├── execution-plan.json
│   └── app-results/<application_id>.json
└── playbooks/                         # Shared-CVE migration recipes reused across apps
```

### 5.2 Relational Schema (`foss-ledger.sqlite` — Node 22+ `node:sqlite`, WAL Mode)

```mermaid
erDiagram
    RUNS ||--o{ APP_SNAPSHOTS : produces
    APPLICATIONS ||--o{ APP_SNAPSHOTS : tracked_in
    APP_SNAPSHOTS ||--o{ FINDINGS : contains
    APP_SNAPSHOTS ||--o{ DAILY_DIFFS : compared_by

    RUNS {
        text run_id PK
        text snapshot_date
        text started_at
        text finished_at
        text status
        int total_apps
        int build_verified_apps
        text scheduler_mode
    }
    APPLICATIONS {
        text application_id PK
        text git_repo_url
        text subpath
        text default_branch
        text ecosystem
        text org_unit
        text owner_team
        text iq_server_url
    }
    APP_SNAPSHOTS {
        text snapshot_date PK
        text application_id PK
        text run_id FK
        text commit_sha
        text discovery_source
        text iq_report_id
        text iq_report_url
        text build_status
        int build_verified
        int build_exit_code
        text build_log_path
        int total_cves
        int cleared_cves
        int open_critical
        int open_high
        int open_medium
        int open_low
        int duration_ms
    }
    FINDINGS {
        text snapshot_date PK
        text application_id PK
        text cve_id PK
        text package_purl PK
        text package_key
        text installed_version
        text target_version
        text severity
        real cvss
        int kev
        real epss
        text reachability
        text track
        text status
        int cleared
        int pr_ready
        text first_seen_date
        int age_days
        text iq_policy_action
        text evidence_path
    }
    DAILY_DIFFS {
        text snapshot_date PK
        text prev_snapshot_date
        text application_id PK
        text cve_id PK
        text package_purl PK
        text diff_type
        text cause_classification
        text prev_severity
        text curr_severity
        int prev_kev
        int curr_kev
    }
```

**Why SQLite WAL + Immutable NDJSON Snapshots (Zero External DB Dependency Required)?**
1. **Idempotent Daily Re-Runs:** Primary keys `(snapshot_date, application_id)` and `(snapshot_date, application_id, cve_id, package_purl)` enforce `INSERT ... ON CONFLICT DO UPDATE` — retrying a failed app at 09:00 AM cleanly updates today's snapshot without creating duplicate trend rows.
2. **Concurrent Multi-Reader Safety:** `PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA busy_timeout = 5000;` allows external dashboards, BI extractors, and other AI agents to execute arbitrary read-only SQL queries concurrently while the daily run streams writes in real time.
3. **Enterprise Scale-Out Path:** The exact same relational schema maps 1:1 to PostgreSQL (`FOSS_LEDGER_PG_URL`) when scaling horizontally across multiple distributed CI runner shards.
4. **Analytics & Agent Compatibility:** `findings.ndjson` can be queried directly by DuckDB (`SELECT * FROM read_ndjson('snapshots/*/findings.ndjson')`), Splunk, Elastic, BigQuery, or lightweight scripts without even opening SQLite.

### 5.3 Daily Diff & Trend Intelligence

When Day $T$ completes, the Diff Engine compares `(snapshot_date = T)` against `(snapshot_date = T-1)` (or latest prior successful snapshot per `application_id` if Day $T-1$ had a transient failure, preventing false churn spikes!):

| Diff Classification | Rule | Actionable Signal |
| :--- | :--- | :--- |
| **`NEW_DISCLOSURE`** | `(app_id, cve_id, purl)` absent on $T-1$, present on $T$, AND `commit_sha(T) == commit_sha(T-1)` | Zero-day / new CVE disclosed on an existing dependency! |
| **`NEW_DEPENDENCY_COMMIT`** | Absent on $T-1$, present on $T$, AND `commit_sha(T) != commit_sha(T-1)` | Developer commit introduced or changed a vulnerable dependency! |
| **`RESOLVED`** | Present & open on $T-1$, absent or `cleared = 1` on $T$ | Vulnerability remediated (Quick Win, Parent BOM, or manual PR) |
| **`PERSISTENT_OPEN`** | Open on both $T-1$ and $T$ | Tracks `age_days = T - first_seen_date` & SLA aging buckets (`>7d`, `>30d`, `>90d`) |
| **`SEVERITY_OR_KEV_ESCALATED`** | Open on both, but `kev: 0 -> 1` OR severity increased (`MEDIUM -> HIGH -> CRITICAL`) | Immediate escalation alert for AppSec / on-call team |
| **`BUILD_REGRESSED`** | `build_verified(T-1) == 1` and `build_verified(T) == 0` | Flags newly broken builds or newly triggered Nexus quarantines |

### 5.4 External Application & Cross-Agent Read-Only Query Interfaces

To ensure other applications, portals, and AI agents can consume the daily vulnerability state cleanly:

1. **Read-Only MCP Toolset (`foss_query`, exposed via `harness/mcp-server.mjs` with `FOSS_MCP_ROLE=reader`):**
   - `foss_query(action: "latest-by-app", applicationId?, orgUnit?, minSeverity?)` -> returns latest vulnerabilities grouped by `application_id` with build status and report paths.
   - `foss_query(action: "daily-diff", date?, compareDate?, applicationId?)` -> returns structured `NEW_DISCLOSURE`, `NEW_DEPENDENCY_COMMIT`, `RESOLVED`, `ESCALATED`, and `BUILD_REGRESSED` lists.
   - `foss_query(action: "trend", applicationId?, orgUnit?, days: 30)` -> returns daily burn-down time series per app or org.
   - `foss_query(action: "search-cve", cveId)` -> instant cross-org blast lookup ("Which applications in the bank are affected by `CVE-2026-XXXXX` today?").
2. **CLI Query Interface:** `cli.mjs query --store <dataDir> --action latest-by-app|daily-diff|trend|search-cve [--json|--csv|--md]`
3. **Zero-Coupling File/DB Access:** Any external service can read `<DATA_DIR>/latest/snapshot.json`, `<DATA_DIR>/latest/apps/<application_id>.json`, `<DATA_DIR>/snapshots/YYYY-MM-DD/findings.ndjson`, or open `<DATA_DIR>/foss-ledger.sqlite` in `SQLITE_OPEN_READONLY` mode.

---

## 6. Deep Engineering Audit: Current Design Weaknesses & Concurrency Blockers

A line-by-line review of the current codebase (`c6372b8`) revealed **7 concrete concurrency blockers** and **6 architectural weaknesses** that MUST be resolved to reliably run daily across an entire organization (100–1,000+ repositories).

### 6.1 Processes & Steps That Block Concurrent Execution Today

| Severity | Blocker in Current Codebase | Exact Location | Why It Blocks / Breaks Concurrency | Required Engineering Fix |
| :---: | :--- | :--- | :--- | :--- |
| **CRITICAL** | **Synchronous `spawnSync` in Layer 4 Native Reachability** | `harness/lib/native-reachability.mjs` (`L463`, `L488`, `L536`) | `tryGoVulnCheck()` (15s timeout) and `tryJavaJdeps()` (10s timeout) execute `spawnSync`, **freezing the entire Node.js event loop** across all parallel workers whenever `--native-reachability` is enabled. | Convert `enhanceReachability()` to `async enhanceReachabilityAsync()` using `spawnAsync()` (or offload native tool invocations to async helper before merging layers). |
| **CRITICAL** | **Global Stall on `await portfolioPrefetchPromise` Inside Every Worker** | `harness/lib/portfolio-orchestrator.mjs` (`L2372`) | Every single worker calls `await portfolioPrefetchPromise` before starting work. If 1 slow NVD/OSV call takes 8s, **all 16 workers stall completely**. Furthermore, in v3 CVE IDs are not in the input CSV—they are discovered per-app during IQ scan! | Remove the global barrier `await portfolioPrefetchPromise`; rely on **streaming per-CVE `withSingleFlight()` coalescing** as each app's IQ scan discovers CVEs. |
| **CRITICAL** | **Bare Git Mirror Concurrent `git worktree add` Lock Collision** | `harness/lib/repo-manager.mjs` (`L97-L120`, `L275-L285`) | `ensureBareMirrorAsync` coalesces `git fetch`, but concurrent `git worktree add` calls on the same bare mirror (e.g., monorepo with 2 `application_id`s or retry) contend on Git's `.git/config.lock` / `packed-refs.lock` and fail with `fatal: Unable to create '.../config.lock'`. | Wrap `git fetch` + `git worktree add` + `git worktree prune` in a **per-mirror async mutex queue** (`withMirrorLock(mirrorPath, fn)`). |
| **CRITICAL** | **Sonatype IQ Server Saturation & Per-`application_id` Evaluation Lock (New v3 Hazard)** | New v3 build-time IQ scan layer | Running 16 parallel `clm-maven-plugin` / `nexus-iq-cli` scans simultaneously against one corporate IQ Server triggers HTTP `429`/`503` queue overload and server-side evaluation lock errors if 2 jobs touch the same `application_id`. | Introduce a **dedicated IQ Concurrency Semaphore** (`--iq-concurrency`, default `4`, decoupled from local build workers) + **per-`application_id` mutex** + **exponential backoff with jitter on `429`/`503`**. |
| **HIGH** | **Non-Atomic Concurrent File Writes (`playbooks/`, `cas-cache/`, `portfolio-history.jsonl`, `portfolio-run.log`)** | `harness/lib/perf-cache.mjs` (`L82`, `L149`, `L241`), `harness/lib/portfolio-orchestrator.mjs` (`L1318`, `L1930`) | Two parallel workers hitting the same Track D library (e.g. `snakeyaml`) simultaneously write the same `playbooks/*.json` and `.md` via raw `fs.writeFileSync`, risking partial/corrupt JSON or Windows `EBUSY`/`EPERM`. | Write via **atomic temp-file + rename** using unique nonce (`${file}.${process.pid}.${nonce}.tmp`) + per-key async lock; move ledger writes to **SQLite WAL single-writer queue**. |
| **HIGH** | **Synchronous Main-Thread CPU & Disk Stalls (`buildRepoMap`, `inspectRepoManifestGraph`, `blast-radius`, `env-preflight`)** | `harness/lib/repo-map.mjs` (`L210-L347`), `harness/lib/portfolio-scheduler.mjs` (`L84-L271`), `harness/lib/blast-radius.mjs` (`L59`, `L90`), `harness/lib/env-preflight.mjs` (`L12-L13`) | `buildRepoMap()` reads & hashes hundreds/thousands of files synchronously on the main thread; `blast-radius.mjs` and `env-preflight.mjs` still use `execFileSync`/`spawnSync`. On 16 concurrent workers with large repos, this causes event-loop jitter and delayed `[ALIVE]` heartbeats. | Convert `blast-radius` & `env-preflight` to `execFileAsync`/`spawnAsync`, and move `buildRepoMap()` into a bounded **Node `worker_threads` pool** (or async `fs.promises` with `setImmediate` yielding). |
| **HIGH** | **Shared Package-Manager Cache Contention (`~/.m2`, `npm`, `pip` global envs)** | `adapters/java-maven/adapter.mjs`, `adapters/node-npm/adapter.mjs`, `adapters/python-pip/adapter.mjs` | Maven `< 3.9` ignores `-Daether.syncContext.named.factory=file-lock` and corrupts `~/.m2/repository` under parallel builds; Python apps without an isolated per-workspace `.venv` can race on global `site-packages`; Gradle daemons spawn unbounded background JVMs that consume RAM outside our worker estimate. | Force `--no-daemon` on Gradle (or cap heap via `GRADLE_OPTS`/`MAVEN_OPTS`), enforce per-workspace isolated `.venv` for Python, configure shared read-only / lock-safe `npm_config_cache` & `PIP_CACHE_DIR`, and support `-Dmaven.repo.local` per concurrency slot on Maven `< 3.9`. |

### 6.2 Additional Architectural Weaknesses to Address Before Org-Wide Daily Rollout

1. **Remote-Only DAG Blindness (`buildPortfolioExecutionPlan`):**
   - *Weakness:* `portfolio-scheduler.mjs` calls `inspectRepoManifestGraph(localPath)` which returns `ecosystem = 'unknown'` and `0` dependency edges whenever a repo is a remote Git URL not already present in `--repo-map`. For an org-wide daily run of 500 Git URLs, Parent-BOM DAG ordering would silently degrade to flat parallel execution!
   - *Fix:* Run a **fast Phase 0.3 Bare-Mirror Manifest Pre-Scan** (`git fetch --depth 1` into bare mirror pool -> read `git show main:pom.xml`, `git show main:package.json`, `git show main:pyproject.toml` directly from Git object store with **zero working-tree checkout**) to construct the 100% accurate org-wide Parent-BOM DAG before launching any builds.
2. **CAS Cache Blindness to Overnight Zero-Day Disclosures:**
   - *Weakness:* `computeAppCasKey` currently skips unchanged Git commits. In a CVE-less daily scan, a **newly disclosed CVE** published today affects an **unchanged commit**!
   - *Fix:* **Never skip Sonatype IQ evaluation on a new calendar day.** Split CAS into two stages: (a) always run daily IQ evaluation (or fast-compare IQ server's latest policy evaluation hash / catalog timestamp), and (b) key remediation CAS on `(commit_sha, iq_findings_hash, nexus_snapshot_hash, policy_hash)` so remediation & report regeneration skip only when BOTH code AND IQ findings are unchanged!
3. **Orphan Child Processes on Worker Timeout / Abort (`exec-async.mjs`):**
   - *Weakness:* `spawnAsync` calls `child.kill('SIGTERM')`. On Windows (`cmd.exe /c mvnw.cmd ...`) and POSIX shells (`/bin/sh -c ...`), killing the shell wrapper **orphans the child `java.exe` / `node.exe` / `pytest` process**, leaking 1–2 GB RAM per timed-out build! Also, there is currently **no default per-app wall-clock timeout** (`timeoutMs = 0`), so one infinite test loop permanently consumes a concurrency slot.
   - *Fix:* Enforce a default per-app wall-clock timeout (`--app-timeout-ms 900000` / 15 min) and terminate the **entire process tree** (`taskkill /PID <pid> /T /F` on Windows; `spawn(..., { detached: true })` + `process.kill(-child.pid, 'SIGKILL')` on POSIX).
4. **Disk & Memory Exhaustion at Organization Scale (500+ Repos/Day):**
   - *Weakness:* `runParallelPortfolio()` currently keeps all `appResults` in memory and retains every cloned `workspaces/<app>-<runId>/` directory on disk indefinitely (~250 GB/day for 500 repos).
   - *Fix:* Stream each completed app directly into `foss-ledger.sqlite` + `snapshots/YYYY-MM-DD/findings.ndjson`, retain only lightweight summary metrics in RAM, and **prune each temporary worktree immediately** (`git worktree remove --force`) after copying out evidence/logs (keeping only the compact shared bare mirror pool!).
5. **Single-Host Throughput Ceiling & Distributed Sharding:**
   - *Weakness:* Even at 16 concurrent workers on a 64 GB host, 500 repos × 2 min average real build + IQ scan = ~62 min on 1 host (acceptable), while 2,000 repos takes ~4+ hours.
   - *Fix:* Add deterministic **horizontal sharding** (`--shard <i>/<N>` hashing `application_id`, with Parent-BOM connected components kept in the same shard!) writing to shared PostgreSQL or merging per-shard NDJSON snapshots into the daily org snapshot before running the Daily Diff Engine.
6. **Monorepo & Multi-App Identity Collisions:**
   - *Weakness:* Current `groupByRepo()` and `saveAppResultManifest()` key exclusively by `repoUrl`, colliding when one monorepo contains multiple Sonatype IQ `application_id`s.
   - *Fix:* Key all state, app results, worktrees, SQLite rows, and `latest/apps/<application_id>.json` by **`application_id`** (with `(git_repo_url, subpath)` as source coordinates).

---

## 7. Phased Implementation Plan (Once Design Approved)

| Phase | Scope | Key Modules |
| :---: | :--- | :--- |
| **Phase 1 — Concurrency & Process Hardening** | Async `native-reachability` & `blast-radius`, process-tree timeouts (`exec-async.mjs`), per-mirror `git worktree` mutex, atomic temp+rename writes, remove global `portfolioPrefetchPromise` barrier, workspace GC pruning. | `exec-async.mjs`, `repo-manager.mjs`, `perf-cache.mjs`, `native-reachability.mjs`, `blast-radius.mjs` |
| **Phase 2 — Minimal Input + `Agent.md` IQ URL + Polyglot IQ Build Scanner** | Org catalog parser `(git_repo_url, application_id, subpath)`, `Agent.md` Sonatype IQ URL extractor (with secret guard), language-adapted build-time IQ scanner (`clm-maven-plugin` / `nexus-iq-cli` / SBOM REST API) behind dedicated IQ semaphore + per-`application_id` lock, bare-mirror `git show` remote DAG pre-scan. | `csv-intake.mjs`, `sdlc-context.mjs`, `sonatype-iq-scanner.mjs` *(new)*, `adapters/registry.json`, `portfolio-scheduler.mjs` |
| **Phase 3 — SQLite WAL Ledger, Daily Snapshots & Diff Engine** | Zero-dependency `node:sqlite` WAL store (`foss-ledger.sqlite`), immutable `snapshots/YYYY-MM-DD/` (`snapshot.json`, `findings.ndjson`, `daily-diff.json`), atomic `latest/` pointer, idempotent daily UPSERT, Day $T$ vs Day $T-1$ diff classifier. | `ledger-store.mjs` *(new)*, `daily-diff.mjs` *(new)*, `portfolio-orchestrator.mjs` |
| **Phase 4 — Cross-Agent Query API & Daily Automation** | Read-only `foss_query` MCP tools (`FOSS_MCP_ROLE=reader`), `cli.mjs query` & `cli.mjs daily-run` commands, JSON schemas, sharding `--shard i/N`, and full E2E daily Day-1 -> Day-2 diff test suite. | `mcp-server.mjs`, `tool-dispatcher.mjs`, `cli.mjs`, `harness/tests/daily-org-iq-ledger.test.mjs` *(new)* |
