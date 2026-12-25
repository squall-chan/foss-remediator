# End-to-End Operational Workflow (SOP)

This guide walks developers, architects, QA leads, AppSec reviewers, and engineering leadership step-by-step through the auditable, **HKMA-aligned (SPM TM-G-1 & TM-C-1 / C-RAF)** FOSS remediation workflow. Every step works identically across **Java, React/Node, Python, Go, Rust, .NET, Ruby, PHP, or custom ecosystems** using **OpenCode v2.5+**, **OpenCode v1.19.x**, **VS Code GitHub Copilot**, or the **standalone portable Agent Skill CLI**.

---

## 1. End-to-End Workflow Diagram

```mermaid
flowchart TD
    PREP["Phase 0A: Restricted Env Pre-Flight & SDLC Alignment<br/>/foss-preflight + sdlc-context (Agent.md & Confluence)<br/>Verify runtime, proxy/CA, caches & bank SDLC rules"] --> P0
    P0["Phase 0B: Enterprise CSV Intake & Adaptive DAG Wave Plan<br/>portfolio-plan -> /foss-portfolio (Wave 0 Parents/Independent -> Wave 1+ Consumers)<br/>AIMD Concurrency + Cross-Wave Propagation + Sonatype IQ"] --> P1
    P1["Phase 1: Source Map, 5-Layer Fail-Closed Reachability & 2-Pass BOM Triage<br/>/foss-triage (Parent/BOM Pass 1 -> Child Pass 2, OSV/NVD/KEV/EPSS + Nexus)<br/>SemVer Minor-First + >=3m EOL (GR-009)"]

    P1 -->|"Quick Win — Track A: Unreachable"| TA["OpenVEX v0.2.0 not_affected<br/>(0 code edits)"]
    P1 -->|"Scrutiny — Track E: No Fix / EOL"| TE["Phase 1.5: 5-Option Proposal + Seam Tests<br/>Pause cleanly at PROPOSAL_READY (GR-008)"]
    P1 -->|"Scrutiny — Track D: Major Jump"| P15["Phase 1.5: Coverage & Impact Deep-Dive<br/>+ 6-Dimension Confidence Test Gen (GR-007)"]
    P1 -->|"Quick Win — Track B Dead / Track C Minor"| P2

    P15 --> P2["Phase 2: Baseline Behavior Lock<br/>/foss-gen-tests + /foss-characterize<br/>Seal baseline tests (GR-001 / GR-002)"]
    P2 -->|"Nexus 403 Quarantine"| QREC["Quarantine Recovery (record-quarantine)<br/>Seal existing tests (GR-002); Quick Wins unblock,<br/>Track D/E escalate as Urgent Build Blocker"]
    QREC -->|"Track B/C"| P3
    QREC -->|"Track D/E"| P5
    P2 -->|"Baseline Green"| P3["Phase 3: Checkpointed Minimal-Impact Patch<br/>/foss-remediate<br/>Budget: <=5 non-test files, <=150 lines (GR-005)"]
    P3 --> P4["Phase 4: 4 Deterministic Verification Oracles<br/>/foss-verify<br/>Build/Tests, Golden Master=0, Exploit/Removal, Rescan"]
    P4 -->|"Fail & Attempt < 3"| P3
    P4 -->|"Attempt 3 Exhausted"| RB["Auto-Rollback to Checkpoint<br/>Escalate to Track E Proposal"]
    P4 -->|"All Oracles Pass"| P5["Phase 5: App Evidence & Quick-Wins-First Report<br/>HUMAN_REVIEW_REPORT.md + per-CVE DEEP_DIVE.md<br/>+ app-results/<app>.json"]
    TA --> P5
    TE --> P5
    RB --> P5
    P5 -->|"Retry failed apps only (portfolio-retry)<br/>Aggregate separately (portfolio-aggregate)"| AGG["Portfolio Aggregation & Executive Trends<br/>EXECUTIVE_PORTFOLIO_SUMMARY.md<br/>Criticality · Burn-Down Trend · Shared CVEs"]
    AGG --> P6["Phase 6: Independent Review Brief & HITL Sign-Off<br/>/foss-review-brief (read-only 3-lens audit)<br/>60-sec Review Brief + PR / CAB Sign-Off"]
```

---

## 2. Where to Access Every Report

Whether you run a single repository or a 50-application enterprise portfolio, reports always follow the exact same predictable structure:

```text
<OUT_DIR>/                                  # Default: .foss-remediator/portfolio
├── EXECUTIVE_PORTFOLIO_SUMMARY.md          # Start here for leadership: criticality counts, trend chart, Adaptive DAG waves, Corporate Parent rollup, shared CVEs
├── PORTFOLIO_SUMMARY.md                    # Flat table of all CVEs across all apps
├── execution-plan.json                     # Event-driven DAG schedule, critical-path priorities, headroom & CAS telemetry
├── portfolio-run.log                       # Live timestamped progress log & [ALIVE] liveness heartbeats across all parallel workers
├── playbooks/                              # Shared-CVE migration recipes (.json + .md) & zero-token AST codemod hints reused across apps
├── cas-cache/                              # Content-addressable app result cache (--cas-cache) for <5ms unchanged-repo skips
├── tickets-export.json & tickets-export.csv # Ready-to-import Jira/ServiceNow tickets (including deduplicated PLATFORM_PARENT_BOM_ESCALATION)
├── runs/<runId>/                           # Immutable point-in-time executive archive for CAB / HKMA auditability
│   ├── EXECUTIVE_PORTFOLIO_SUMMARY.md
│   └── portfolio-metrics.json
├── portfolio-report.csv                    # Round-trip CSV export (preserves sonatype_iq_report)
├── portfolio-metrics.json                  # Structured JSON metrics for dashboards / BI
├── portfolio-history.jsonl                 # Append-only snapshot ledger across runs (burn-down trend source)
├── app-results/                            # One JSON manifest per app (enables targeted retry & separate aggregation)
│   └── <app-slug>.json
└── workspaces/<app-slug>-<runId>/          # (Or <targetRepo>/ for single-repo runs)
    └── .foss-remediator/
        ├── ENV_PREPARATION_GUIDE.md        # Phase 0A restricted-env checklist
        ├── sdlc-context.json               # Discovered Agent.md + Confluence SDLC directives
        ├── audit-log.jsonl                 # Immutable tool, guardrail & quarantine audit trail
        └── evidence/
            ├── HUMAN_REVIEW_REPORT.md      # Start here for app devs: Section 1 Quick Wins -> Section 2 Scrutiny
            └── <CVE-ID>/
                ├── DEEP_DIVE.md                        # Full technical analysis (blast radius, code paths, Mermaid, FMEA, IQ, quarantine, confidence)
                ├── COVERAGE_IMPACT_AND_TEST_PROPOSAL.md # Track D breaking-API & coverage gap analysis
                ├── REMEDIATION_PLAN_PROPOSAL.md        # Track E 5-option trade-off matrix (GR-008)
                ├── TEST_GENERATION_PLAN.md             # 6-dimension confidence test plan & traceability
                ├── <CVE-ID>.openvex.json               # Track A OpenVEX v0.2.0 attestation
                ├── PR_DESCRIPTION.md                   # Ready-to-paste PR description with HITL checklist
                └── SUMMARY.md & bundle.json            # HKMA TM-G-1 / C-RAF compliance bundle
```

- **For Senior Leadership / CISO:** Open `<OUT_DIR>/EXECUTIVE_PORTFOLIO_SUMMARY.md`. Click any application link to drill down into that app's `HUMAN_REVIEW_REPORT.md`, or click any item in the Priority Action Queue to jump straight to its `DEEP_DIVE.md`.
- **For Developers (Junior & Senior):** Open `<repo>/.foss-remediator/evidence/HUMAN_REVIEW_REPORT.md`. Approve **Section 1 (Quick Wins)** first, then inspect **Section 2 (Scrutiny)** using the linked `DEEP_DIVE.md`, `Impact`, `5-Option Plan`, and `Test Plan` files.

---

## 3. Step-by-Step Operational Playbook

### Phase 0A — Restricted Environment Pre-Flight & SDLC / Confluence Alignment

Before remediating in a restricted corporate workstation or sandbox, verify the runtime/caches and load team SDLC rules from `Agent.md` / Confluence:

- **In OpenCode / VS Code Copilot:**
  - Run `/foss-preflight` (calls `foss_audit` `action: "preflight"`)
  - Run `foss_audit` with `action: "sdlc-context"`
- **Standalone Skill CLI:**
  ```bash
  node ~/.agents/skills/foss-remediator/scripts/cli.mjs preflight --target /path/to/target-repo
  node ~/.agents/skills/foss-remediator/scripts/cli.mjs sdlc-context --target /path/to/target-repo [--fetch-confluence]
  ```
- **Checklist Before Phase 1:**
  1. Follow strict **4-tier internal toolchain setup precedence (`runtime-resolver.mjs`)**: **`1. Explicit User Instructions / CLI / Agent.md` → `2. Repo-local manifests & version pins` (`pom.xml`/parent `<java.version>`, `.sdkmanrc`, `.tool-versions`, `.nvmrc`, `.python-version`, `global.json`) → `3. Best-effort Internal Confluence setup guides & internal Nexus/Artifactory URLs` → `4. Host environment defaults`**.
  2. Confirm the detected runtime (`JDK 8/11/17/21`, `Node 16/18/20/22/24`, `Python 3.9–3.13`, `.NET 6–10`, `Go`, `Rust`, `Ruby`, `PHP`) shows **`PASS`** in `.foss-remediator/ENV_PREPARATION_GUIDE.md`; per-repo runtime version differences across **all ecosystems** (not just JDK!) are isolated via scoped per-subprocess env overlays (`JAVA_HOME`, `NODE_HOME`, `PYTHON_HOME`, `DOTNET_ROOT`, `GOROOT`, `RUSTUP_TOOLCHAIN`, `PATH` — zero global contention) with automatic `PIVOT_SWITCH_BUILD_RUNTIME` recovery on runtime mismatch and adaptive build timeout extension (`1.5× -> 2.0×`) instead of immediate timeout failure.
  3. Configure corporate TLS Root CA certificates (`NODE_EXTRA_CA_CERTS`, `PIP_CERT`, `SSL_CERT_FILE`, or JDK `cacerts`) and internal Nexus/Artifactory mirrors (`~/.m2/settings.xml`, `.npmrc`, `pip.conf`).
  4. Pre-warm baseline dependencies and verify the untouched repo passes existing smoke tests while mirror/internet access is available (then leverage **Principle #15** fast-I/O scratch storage — Windows Dev Drive ReFS or VM-local OverlayFS/ext4 — shared toolchain caches, and two-phase warmup-then-offline verification).
  5. Review discovered `Agent.md` / `AGENTS.md` / Confluence SDLC & toolchain setup directives (internal Nexus sources, JDK/Node/Python/.NET requirements, branch naming, Jira/CAB ticket IDs, release windows). External packages are verified strictly against the **Top 5 Most Reliable External Sources** (`OSV.dev`, `NVD API v2`, `GitHub Security Advisories (GHSA)`, `CISA KEV`, `Canonical Upstream Package Registries`) **ONLY** when truly no internal version meets the IQ advisory requirement, and are emitted strictly as record-only in **two separate tiers: `quick-wins-external/` and `track-D-external/`** with all 8 version & URL details and 100% accuracy verification (`accuracy-audit.json`).
  6. **Production Portfolio Scale & Sandbox Resilience Defaults:** Daily runs (`daily-run`) automatically enable **`--cas-cache` + `--resume`** (skipping unchanged repos in `< 5ms`; disable via `--no-cas-cache` / `--no-resume` / `--force-rebuild`), skip `--post-scan-iq` whenever `patches === 0`, offload `code-graph.sqlite` generation to a non-blocking `worker_threads` pool, cap/time-box `BUILD_RECOVERY_BISECT` (`<= 8` rounds / `<= 300s`), and adaptively skip sandbox-blocked external downstream / cluster integration tests while keeping all unit & CVE characterization tests active (`GR-003` & `STOP-003` safe). See [docs/INSTALLATION.md](../INSTALLATION.md) for copy-paste setup commands.

---

### Phase 0B — Enterprise CSV Intake & Adaptive DAG Wave Execution

Prepare your CI SAST/SCA CSV export with at least `github_url, cve_id` (plus optional `app_name`, `severity`, `package_key`/`component`, `installed_version`, `fixed_version`, `sla_due_date`, and `sonatype_iq_report` — see [`examples/enterprise-portfolio-e2e/enterprise-intake.csv`](../../examples/enterprise-portfolio-e2e/enterprise-intake.csv)):

```csv
github_url,cve_id,app_name,severity,component,sla_due_date,sonatype_iq_report
https://github.internal/platform/hkbank-base-parent,CVE-2022-42889,hkbank-base-parent,CRITICAL,org.apache.commons:commons-text,2026-12-20,
https://github.internal/payments/hk-remittance-service,CVE-2022-1471,hk-remittance-service,CRITICAL,org.yaml:snakeyaml,2026-12-20,https://iq.internal/ui/links/application/hk-remittance-service/report/abc123
https://github.internal/digital-channels/hk-remittance-portal,CVE-2021-23337,hk-remittance-portal,HIGH,lodash,2026-12-28,https://iq.internal/ui/links/application/hk-remittance-portal/report/def456
```

- **Step 0B.1 — Inspect Adaptive DAG Waves & CPU/Memory Concurrency Before Dispatching Subagents (`portfolio-plan`):**
  When running parallel subagents across a multi-repo portfolio, **always check out and build from `main` by default (`--base-branch main`)** and let the scheduler compute optimal concurrency from live CPU & memory headroom (`--concurrency auto`):
  ```bash
  node ~/.agents/skills/foss-remediator/scripts/cli.mjs portfolio-plan \
    --csv path/to/enterprise-inventory.csv \
    --repo-map path/to/repo-map.json \
    --concurrency auto
  ```
  - **No Parent BOM Dependencies (`PARALLEL_SINGLE_WAVE`):** When pre-scan finds 0 intra-portfolio Parent BOM / shared library edges, **all applications run in full parallel immediately** in Wave 0 at the maximum safe CPU/memory headroom limit.
  - **Parent BOM Dependencies Present (`ADAPTIVE_DAG_WAVES`):** **Wave 0** schedules upstream Parent BOM / shared library repos **and** completely independent apps concurrently; **Wave 1 / Wave 2+** hold only downstream consumers until their upstream wave completes, propagating Wave `k` outcomes (`UPGRADED->X.Y.Z` vs. `BLOCKED_MAJOR`/`BLOCKED_NO_FIX`/`FAILED`) dynamically.
- **Option 1 — Full Adaptive Wave Portfolio Run (Recommended):**
  - **In OpenCode / VS Code Copilot:** `/foss-portfolio path/to/enterprise-inventory.csv`
  - **Standalone Skill CLI:**
    ```bash
    # Checks out & builds from `main` by default, enforces mandatory best-effort real build verification (NEVER static-only),
    # streams live progress + 5s [ALIVE] heartbeats to stderr (and <outDir>/portfolio-run.log) while keeping stdout pure JSON,
    # maximizes concurrency from CPU/memory headroom (`--concurrency auto`), and uses zero-barrier Event-Driven DAG + caching
    node ~/.agents/skills/foss-remediator/scripts/cli.mjs portfolio-run \
      --csv path/to/enterprise-inventory.csv \
      --out-dir .foss-remediator/portfolio \
      [--base-branch main] [--concurrency auto] [--heartbeat-ms 5000] \
      [--cas-cache] [--mirror-dir ~/.foss-mirrors] [--disk-cache-dir ~/.foss-cache] \
      [--nexus-urls https://nexus-hk.internal,https://nexus-sg.internal] [--runtime-trace jvm-classload.log] [--use-worktree]
    ```
- **Option 2 — Decoupled Execution, Failure Retry & Separate Aggregation:**
  ```bash
  # Step 1: Run parallel app workers without aggregating yet
  node ~/.agents/skills/foss-remediator/scripts/cli.mjs portfolio-run \
    --csv path/to/enterprise-inventory.csv \
    --out-dir .foss-remediator/portfolio \
    --concurrency 4 \
    --no-aggregate

  # Step 2 (if any app failed transiently): Retry ONLY failed app(s) without re-running completed apps
  node ~/.agents/skills/foss-remediator/scripts/cli.mjs portfolio-retry \
    --csv path/to/enterprise-inventory.csv \
    --out-dir .foss-remediator/portfolio \
    --concurrency 4

  # Step 3: Run executive aggregation separately anytime (reads <outDir>/app-results/*.json and/or --repos)
  node ~/.agents/skills/foss-remediator/scripts/cli.mjs portfolio-aggregate \
    --out-dir .foss-remediator/portfolio
  ```
- **Option 3 — Intake Only (Manual single-repo follow-up):** `/foss-batch path/to/report.csv` or `cli.mjs batch-intake --csv path/to/report.csv`.

---

### Phase 1 — Reliable External Advisory Lookup, Internal Nexus Comparison & 5-Track Routing

- **In OpenCode / Copilot:** `foss_sca` (`advisory-lookup` / `nexus-check`) + `/foss-triage .` *(or full repo workflow `/foss-run .`)*
- **Standalone Skill CLI:**
  ```bash
  node ~/.agents/skills/foss-remediator/scripts/cli.mjs advisory-lookup --cve CVE-2022-42889 [--live]
  node ~/.agents/skills/foss-remediator/scripts/cli.mjs nexus-check --cve CVE-2022-42889 --pkg org.apache.commons:commons-text --installed 1.9 [--nexus-url https://nexus.internal]
  node ~/.agents/skills/foss-remediator/scripts/cli.mjs triage --target . --csv path/to/ci-scan-report.csv --min-eol-months 3
  ```
- **Best-Effort Non-Stop Execution Strategy (Internal Sonatype IQ-First Triage → Multi-Nexus Reconciliation → Adaptive Parallelism):**
  1. **Internal Sonatype IQ REST API First -> Mandatory `clm-maven-plugin:evaluate` Build Fallback (`createIqDiscoveryCoordinator` / `queryIqComponentRemediation`):** During discovery, query your internal Sonatype IQ REST API v2 first (`~200 ms`, `0` JVM). **Whenever obtaining the Sonatype IQ report via REST API fails** (HTTP `401`/`403`/`404`/`5xx`, timeout, missing scan, or stale report), **automatically fall back to executing a live `com.sonatype.clm:clm-maven-plugin:evaluate` Maven build** (or `nexus-iq-cli` for non-Maven repos) to generate the Sonatype IQ report (isolated from REST circuit-breaker errors; post-remediation rescans ALWAYS run live `clm-maven-plugin:evaluate`). Harvest all IQ remediation fields (`next-non-failing`, `next-no-violations`, `suggestedVersionChanges`, per-issue fixed ranges), resolve parent-managed Maven versions before track routing so same-major minor fixes reliably appear in **Tier 1 Quick Wins**, and fall back in parallel to external reliable sources (**OSV.dev**, **NVD CVE API v2**, **CISA KEV**, **FIRST EPSS**) whenever IQ is unreachable (`> 10s`), lacks a fix, or recommends only a major jump.
  2. **Reconcile Against All Available Internal / Multiple Nexus Registries in Parallel + Record-Only External Fix Version & URL (Only When No Internal Fix Exists) (`queryNexusAvailableVersionsBatch` / `queryExternalPublicRegistryFix` / `nexus-check`):** Best-effort queries one or **multiple Nexus / Artifactory URLs** (`--nexus-urls url1,url2` / `NEXUS_URLS` or `--nexus-map`) concurrently, merging available non-quarantined versions while fail-safe excluding any version quarantined by *any* corporate Nexus Firewall, to pick the best EOL-safe version actually buildable internally. **ONLY when no internal fix exists**, best-effort resolves the upstream fix version from reliable external sources (OSV.dev, NVD, GitHub Advisories, public upstream registries: Maven Central, npmjs, PyPI, pkg.go.dev, NuGet, crates.io, RubyGems, Packagist) and **RECORDS ONLY `externalFixVersion` + clickable `externalFixUrl`** (`externalFixRecordOnly: true`, **NEVER applied to manifests or source code**) in JSON state, `DEEP_DIVE.md`, `TIER_3_TRACK_E_NOFIX_EOL_REPORT.md`, and Excel `.xlsx` CVE breakdowns.
  3. **Execute in Parallel When No Parent/Grandparent BOM Dependencies Exist (or Adaptive DAG Waves When Present):** Runs all independent repos concurrently in Wave 0; sequences downstream Parent or multi-level Grandparent BOM consumers into Wave 1+. Within each Java repo, resolves multi-level `<parent>` POM chains (`leaf -> sub-parent -> root -> squad -> corp -> OSS`, up to 12 levels, closest-first Maven precedence with fail-closed Rank-1 `<dependencyManagement>` on opaque BOMs / literal shadowing / unresolved ancestors), applies Quick Wins (Track B unused removal, Track C minor/patch upgrade, Track A OpenVEX) first -> then Track D major-upgrade impact analysis + complementary confidence tests -> then Track E no-fix 5-option proposals + complementary seam tests without stopping midway.
  4. **Always Generate Markdown Reports Regardless of Build Outcome (NEVER Static-Only):** Real native builds run by default (`verifyBuild = true`). Even if a build fails or a library is quarantined by Nexus, `HUMAN_REVIEW_REPORT.md`, per-CVE `DEEP_DIVE.md`, and `EXECUTIVE_PORTFOLIO_SUMMARY.md` are **always generated** with the exact `buildStatus` (`BUILD_PASSED`, `BUILD_PASSED_AFTER_QUARANTINE_UNBLOCK`, `BUILD_FAILED`, `BUILD_BLOCKED_QUARANTINE`, or `BUILD_NOT_EXECUTED_UNVERIFIED`) documented upfront.
- **5 Deterministic Tracks:**

| Priority | Track | Meaning | Next Step |
| :--- | :--- | :--- | :--- |
| **Quick Win** | **Track B (`DEAD_DEPENDENCY_REMOVAL`)** | 0 imports & 0 transitive dependents | Lock smoke test -> remove dependency immediately. |
| **Quick Win** | **Track C (`MINOR_OR_PATCH_UPGRADE`)** | EOL-safe (`>= 3m`) same-major fix exists (**tried first**) | Lock baseline + exploit test -> non-breaking minor/patch bump. |
| **Quick Win** | **Track A (`OPENVEX_NOT_AFFECTED`)** | Vulnerable symbol has 0 reachable call paths | Emit OpenVEX v0.2.0 (`foss_vex`) -> **0 code edits**. |
| **Scrutiny** | **Track D (`MAJOR_UPGRADE_DEEP_DIVE`)** | Only EOL-safe fix is a major jump | **Mandatory Phase 1.5** (`GR-007`) + confidence test suite before editing. |
| **Scrutiny** | **Track E (`NO_FIX_REMEDIATION_PLAN`)** | No upstream fix or all fixes `< 3m` EOL | **Mandatory Phase 1.5** -> pause at `PROPOSAL_READY` (`GR-008`) for Architect/AppSec sign-off. |

---

### Phase 1.5 — Deep Impact Analysis & Context-Backed LLM Test Synthesis (Tracks D & E — NEVER Static Templates)

- **In OpenCode / Copilot:** `foss_impact` + `/foss-gen-tests . <CVE-ID>` (invokes `@foss-test-architect` using `foss_test_gen` `action: "synthesis-context"`, then `action: "verify-and-seal"`)
- **Standalone Skill CLI:**
  ```bash
  node ~/.agents/skills/foss-remediator/scripts/cli.mjs impact --target . --cve CVE-2022-1471
  node ~/.agents/skills/foss-remediator/scripts/cli.mjs test-context --target . --cve CVE-2022-1471
  node ~/.agents/skills/foss-remediator/scripts/cli.mjs gen-tests --target . --cve CVE-2022-1471 --require-structured-comments
  ```
- **Zero Static Templates (`Principle #10` / `P3` / `GR-010v2`):** Static test templates (`--write-scaffold` / `action: "scaffold"`) are **strictly forbidden** and deterministically blocked. Every test case MUST be synthesized by an LLM fed with:
  1. Exact repository source snippets (`code-graph.sqlite`) showing the invoked methods, passed arguments/option keys, and **downstream return-value usage & caller contracts**,
  2. Full **CVE report context** (CVSS, CWE, KEV/EPSS, Sonatype IQ report, reachability path),
  3. Deep **library-specific major-upgrade failure modes** (`major-upgrade-failure-modes.mjs`), and
  4. The **12 Industry SOTA Testing Design Principles (`P1`–`P12`)** (Behavior-First, Mock Object Isolation keeping the target FOSS library real, Zero Static Templates & Structured Developer Comments, ISTQB EP/BVA, Branch/Exception Pinning, Feathers Characterization Lock, Differential Golden Master Parity, Metamorphic/Property Invariants, Pact Wire Seams, Dual-Mode Offline Exploit/Removal Proof, FIRST Hygiene, and Fail-Closed `P12` Call-Site Mutation Sensitivity).
- **Mandatory Structured Developer Rationale Comments:** Every synthesized test file and test case MUST carry structured docblock/header comments containing all 6 tags (`CVE`, `Call-Site`, `Return-Contract`, `Failure-Mode`, `Principles`, `Rationale`) so developers can immediately relate each test back to their repo's call site and understand *why* it guards the upgrade. These comments are audited by `GR-010v2` and automatically rendered in `DEEP_DIVE.md`, `SUMMARY.md`, and `CI_BEHAVIORAL_PARITY_GATE.md`.
- **What Gets Generated & Verified:**
  - Quantitative **Structural Blast Score & Risk Tier**, concrete **Execution Code Paths (`Entry Point -> Hops -> Sink @ file:line`)**, Mermaid call-graph slice, and **FMEA** table.
  - `TEST_GENERATION_PLAN.md`, `TEST_SYNTHESIS_BRIEF.md`, and `test-synthesis-context.json` plus exact **Call-Site-Scoped Confidence Score (`>= 80%` gate)** and 1:1 `CRITICAL` failure-mode guard coverage:
    $$\text{Confidence Score (\%)} = \text{round}\left(\frac{\text{Satisfied Call-Site-Scoped Dimensions}}{\text{Total Required Dimensions}} \times 100\right)$$
  - Verified before PR merge by the **8-Check Hard CI Behavioral-Parity Gate** (`cli.mjs ci-gate --target . --min-confidence 80 --run-build --run-mutation --require-golden-master --require-structured-comments`, exiting `2` on any regression).

---

### Phase 2 — Baseline Characterization Lock (`GR-001` & `GR-002`)

- **In OpenCode / Copilot:** `/foss-characterize . <CVE-ID>`
- **Standalone Skill CLI:** `node ~/.agents/skills/foss-remediator/scripts/cli.mjs characterize --target .`
- **Mandatory Gate:**
  1. Run existing + generated characterization tests against the **unmodified vulnerable baseline** until 100% green (`>= 80%` confidence readiness).
  2. Seal baseline test files (`foss_state` `seal-baseline`) and transition to `BASELINE_LOCKED`. From this moment onward, **`GR-002` blocks any modification to sealed tests**.
  3. *(If the baseline build is blocked by an internal Nexus Firewall `403` Quarantine, follow Scenario D below.)*

---

### Phase 3 & Phase 4 — Minimal-Impact Remediation & 4 Verification Oracles

- **In OpenCode / Copilot:** `/foss-remediate . <CVE-ID>` followed by `/foss-verify . <CVE-ID>`
- **Standalone Skill CLI:**
  ```bash
  node ~/.agents/skills/foss-remediator/scripts/cli.mjs remediate --target . --action UPDATE_VERSION --pkg <pkg> --version <ver>
  node ~/.agents/skills/foss-remediator/scripts/cli.mjs verify --target .
  node ~/.agents/skills/foss-remediator/scripts/cli.mjs rescan --target . --cve <CVE-ID>
  ```
- **Minimal-Impact, SOTA Build Acceleration (Principle #15) & 4-Oracle Rules:**
  - Saves a clean baseline checkpoint before editing; enforces diff budget (`<= 5` non-test files, `<= 150` net lines, `GR-005`) and `>= 3`-month EOL (`GR-009`).
  - **2-Stage Fast Inner OODA -> Full Certification Gate (100% `GR-003`/`STOP-003` Safe):** During inner OODA repair trials, use incremental targeted builds with hierarchical thread budgeting (`floor(cores / activeWorkers)`), pre-warmed offline flags (`-o`/`--offline`/`--prefer-offline`/`--no-restore`), and native toolchain accelerators (`mvnd`, `MAVEN_OPTS="-XX:+TieredCompilation -XX:TieredStopAtLevel=1"`, `rwlock-local` solo vs. `file-lock` multi-JVM, Surefire `reuseForks=true`, Gradle `--configuration-cache --build-cache`, `pnpm`/`NODE_COMPILE_CACHE`/`tsgo`, `uv` + `pytest-xdist --dist=worksteal`, `GOCACHE`/Go 1.25 `GOMAXPROCS`, `sccache` + `CARGO_INCREMENTAL=0` + `mold` + `cargo-nextest`, `.NET 9/10` decoupled `restore -> build --no-restore -> test --no-build --no-restore` + MTP, `Bootsnap`/YJIT, `ParaTest`/OPcache CLI; see [SOTA Build Optimization Research](../research/2026-12-24-sota-polyglot-toolchain-build-optimization.md)). **Always run the full repository test suite (`testsExecuted >= 1`) before marking any tier `prReady`.**
  - **All 4 Oracles Must Pass:** (1) Clean Build & Regression Tests (no `-DskipTests`/`--no-verify`, `GR-003`), (2) Golden Master Behavioral Parity (`diff = 0`), (3) Offline Exploit/Clean-Removal Proof, (4) Read-Only Post-Fix SCA Rescan.
  - **Bounded Repair Loop:** At most **3 bounded repair attempts** before automatic checkpoint rollback and escalation to a Track E proposal.

---

### Phase 5 & Phase 6 — Quick-Wins-First Reports, Independent Review Brief & HITL Sign-Off

- **Generate App Reports:** `foss_audit` (`bundle-evidence` per CVE, then `human-review-report`) or:
  ```bash
  node ~/.agents/skills/foss-remediator/scripts/cli.mjs evidence --target . --cve <CVE-ID> --summary "<concise rationale>"
  node ~/.agents/skills/foss-remediator/scripts/cli.mjs review-report --target . --test-summary "<test oracle summary>"
  ```
- **Independent Read-Only Review Brief (Phase 6):** Run `/foss-review-brief` (`foss-review-summarizer`) in a fresh, read-only context to verify `git diff`, test assertions, and `HUMAN_REVIEW_REPORT.md` into a 1-page review brief.
- **Human Sign-Off (Never Auto-Pushed / Never Auto-Merged):**
  - **Developer / Peer Reviewer:** Fast-tracks **Section 1 Quick Wins** (`HUMAN_REVIEW_REPORT.md`).
  - **Tech Lead / QA Lead:** Reviews **Section 2A Major Upgrades** + linked `DEEP_DIVE.md` + confidence score (`>= 80%`) + staging checks.
  - **Application Architect / AppSec:** Signs off **Section 2B No-Fix / EOL Options 1–5** (`REMEDIATION_PLAN_PROPOSAL.md`) and OpenVEX attestations. Once Option 1 is approved, record `humanApprovedPlan: true` via `foss_state` to execute under sealed seam tests.

---

## 4. Handling Special Enterprise Scenarios

### Scenario A — Daily Zero-CVE Org Runs, Internal Sonatype IQ Triage & Mounted Sandbox SQLite Storage
- **Minimal Org Catalog (`daily-run`):** Pass a CSV with only `(git_repo_url, application_id)` (no CVE IDs needed) and configure your internal Sonatype IQ Server URL in `Agent.md` (credentials via `SONATYPE_IQ_USER`/`SONATYPE_IQ_PASSWORD` or `SONATYPE_IQ_TOKEN` env vars only — never in Git).
- **Mounted Persistent SQLite Database (Sandboxed OpenCode / Docker):** Point `--db-path` or `FOSS_LEDGER_DB_PATH` (or `CYBER_LEDGER_DB_PATH`) to an externally mounted persistent folder so daily vulnerability history, snapshots, and Day $T$ vs. Day $T-1$ diffs survive sandbox restarts:
  ```bash
  node packages/cyber-core-harness/cli.mjs daily-run \
    --catalog org-repos.csv \
    --db-path /mnt/cyber-data/foss-ledger.sqlite \
    --data-dir /mnt/cyber-data \
    --prune-workspaces

  # Query from another app or read-only agent (FOSS_MCP_ROLE=reader)
  node packages/cyber-core-harness/cli.mjs query daily-diff --db-path /mnt/cyber-data/foss-ledger.sqlite
  ```
- **Internal Sonatype IQ-First Intel Triage & 10-Second Failover:**
  - During build-time IQ scans (or legacy CSV runs with `sonatype_iq_report`), safe fix versions are triaged **inside your internal Sonatype IQ Server first** (Component Remediation API v2 -> `INTERNAL_SONATYPE_IQ_VERIFIED`, 0 outbound internet calls).
  - If Sonatype IQ is **not reachable within 10 seconds** (`SONATYPE_IQ_TIMEOUT_MS=10000`) or returns no remediation for a CVE, an **origin-level circuit breaker** trips immediately and the harness **automatically falls back to external reliable intel sources** (**OSV.dev** primary → **NVD API v2** secondary → **CISA KEV** + **FIRST EPSS**), unless strict `--offline` (`FOSS_OFFLINE_MODE=true`) is forced.
- **Host-to-Sandbox Pre-Fetch (Zero-Network Sandbox Parity):**
  - Outside the sandbox (developer workstation or CI prep stage with IQ + Nexus access):
    ```bash
    node ~/.agents/skills/foss-remediator/scripts/cli.mjs prefetch-intel \
      --csv path/to/enterprise-inventory.csv \
      --out-dir .foss-intel \
      [--nexus-url https://nexus.internal]
    ```
  - Inside the restricted sandbox (**0 network calls**):
    ```bash
    node packages/cyber-core-harness/cli.mjs portfolio-run \
      --csv path/to/enterprise-inventory.csv \
      --intel-dir .foss-intel \
      --offline
    ```
- **Auth & Internal URL Configuration (Zero Hardcoded URLs):**
  - Dynamic internal URL: parsed directly from each CSV `sonatype_iq_report` link (preserving custom ports and reverse-proxy subpaths like `/nexus-iq`), or configured explicitly via `--iq-url <https://your-internal-iq-host:port[/context]>` / `SONATYPE_IQ_URL` (also resolves relative report paths in CSVs).
  - Live Nexus IQ Server auth: export `SONATYPE_IQ_USER` + `SONATYPE_IQ_PASSWORD` (User Token) or `SONATYPE_IQ_TOKEN`.
  - Offline / Air-Gapped: `--intel-dir <dir> --offline`, `FOSS_INTEL_DIR`, `SONATYPE_IQ_CACHE_DIR`, or `--iq-map <map.json>`.
  - On-demand query: `cli.mjs iq-query --report <url-or-json> [--cve <CVE-ID>]` or `foss_sca` `action: "iq-query"`.
- **Where Details Appear:** Embedded in each CVE's `DEEP_DIVE.md` (`## Sonatype IQ Intelligence`: policy name, threat level, waived status, direct vs. transitive dependency, CWE, IQ recommended version, or sandbox failover status) and linked in `HUMAN_REVIEW_REPORT.md`.

### Scenario B — Aligning SDLC Processes via `Agent.md` & Internal Confluence
- **How It Works:** `sdlc-context` automatically discovers `Agent.md`, `AGENTS.md`, `.opencode/AGENTS.md`, `.github/copilot-instructions.md`, and `CLAUDE.md`, extracts SDLC rules and Confluence page URLs (`viewpage.action?pageId=...`, `/wiki/spaces/...`, `/display/...`), and persists `.foss-remediator/sdlc-context.json`.
- **Auth, MCP & Offline Options:**
  - Live Confluence Data Center / Cloud: export `CONFLUENCE_PAT` (or `CONFLUENCE_USER` + `CONFLUENCE_API_TOKEN`).
  - MCP Server: if OpenCode / VS Code Copilot has a Confluence MCP server configured, the orchestrator agent queries the extracted Confluence URLs through MCP.
  - Offline: export `CONFLUENCE_CACHE_DIR` or pass `--confluence-map <map.json>`.
- **Where Details Appear:** Summarized in `HUMAN_REVIEW_REPORT.md` under `## 5. SDLC & Internal Confluence Alignment`.

### Scenario C — Mid-Run Failure & Separate Aggregation
- Every application worker writes `<outDir>/app-results/<app-slug>.json` as soon as it finishes or fails.
- If 1 application out of 20 fails due to a transient Git/network issue, the other 19 apps finish unaffected.
- Fix the transient issue, run `cli.mjs portfolio-retry --csv ... --out-dir ...` to re-run **only** the failed app, and run `cli.mjs portfolio-aggregate --out-dir ...` separately to regenerate `EXECUTIVE_PORTFOLIO_SUMMARY.md` and record the next burn-down snapshot in `portfolio-history.jsonl`.

### Scenario D — Internal Nexus Firewall Already Quarantined a Baseline Library
- **The Problem:** Raising the internal security baseline causes Nexus Firewall / JFrog Xray to return `403 Forbidden (Quarantined)` on an already-deployed library, blocking Phase 2 baseline builds before edits can begin.
- **How the Harness Handles It Safely:**
  ```bash
  node packages/cyber-core-harness/cli.mjs record-quarantine \
    --target <repoDir> --cve <CVE-ID> --log <build-error-log> --seal <existing-test-files>
  ```
  - **Quick Wins (Track B unused / Track C minor):** Seals existing tests (`GR-002` stays active!), records `BASELINE_QUARANTINED` in `audit-log.jsonl`, unblocks via the minimal non-breaking bump/removal, runs full post-unblock verification, and discloses `[Nexus Quarantined Baseline]` in reports.
  - **Scrutiny Items (Track D major / Track E no-fix):** `GR-007` and `GR-008` remain strictly enforced. Static impact analysis & 6-dimension confidence test plans still complete, and the item is flagged as an **Urgent Build Blocker** in `EXECUTIVE_PORTFOLIO_SUMMARY.md` and `DEEP_DIVE.md` with 3 concrete unblock paths (offline cache characterization, time-boxed Nexus staging waiver, or sealed post-upgrade verification with Senior + QA sign-off).

### Scenario E — Java Repository Has a Parent POM / Imported BOM That Is Also in the CVE List
- **Fail-Closed Parent Guard:** `<parent>` POMs and `<scope>import</scope>` BOMs are automatically inventoried and can **never** be misrouted to Track A (`OPENVEX`) or Track B (`DEAD_DEPENDENCY_REMOVAL`).
- **Two-Pass Execution (Pass 1 Parents/BOMs → Pass 2 Child CVEs):**
  1. **Same-Major OSS Parent/BOM (`spring-boot-starter-parent`, `spring-boot-dependencies`):** Upgraded first in Pass 1 (`UPDATE_PARENT_VERSION` / `UPDATE_BOM_VERSION`). Any stale manual pins (`<snakeyaml.version>` etc. `<=` the upgraded parent's managed version) are automatically stripped, and resolved child CVEs are closed as **`SUBSUMED_BY_PARENT_UPGRADE`** with **0 redundant `<dependencyManagement>` overrides**.
  2. **Major Parent Jump (e.g., Spring Boot `2.7.18 -> 3.5.6`, rejecting imminent-EOL `4.0.0`):** Parent routes to **Track D** without editing `<parent>`. In Pass 2, the **Compatibility-Boundary Gate** blocks unsafe cross-major child pins (Spring 6+, Tomcat 10+, Logback 1.4+, Hibernate 6+ on Boot 2.7 / Java 11) and bundles them under the Parent Track D plan, while safe same-major child fixes use **Cohesive BOM Family Property Overrides** (`<jackson-bom.version>`, `<netty.version>`, `<tomcat.version>`) tagged with `<!-- FOSS-REMEDIATOR TEMPORARY OVERRIDE ... -->`.
  3. **Internal Corporate Parent (`com.hkbank:*`):** **Never detached** from `pom.xml`. Routes to Track E Platform Engineering escalation and rolls up across all affected apps into a single deduplicated **`PLATFORM_PARENT_BOM_ESCALATION`** ticket in `tickets-export.json`/`.csv` and `EXECUTIVE_PORTFOLIO_SUMMARY.md`.
  4. **In-Repo Multi-Module Parent (`<relativePath>../pom.xml</relativePath>`):** Redirected via `IN_REPO_PARENT_REDIRECT` so the aggregator root `pom.xml` is patched once.

### Scenario F — Multi-Tier Parent BOM DAGs & Adaptive Subagent Parallelism
- **How It Works:** `portfolio-run` (and `portfolio-plan` for manual subagent dispatch) pre-scans manifests across all repos in the CSV to detect `MAVEN_PARENT_POM`, `MAVEN_IMPORTED_BOM`, and internal npm/Python dependency edges, breaks cycles deterministically, and schedules topological waves:
  - **Wave 0:** Upstream Parent BOMs + unrelated independent apps run concurrently.
  - **Wave 1+:** Downstream consumers execute only after their upstream wave completes, receiving live upstream outcomes:
    - If Wave `k` **UPGRADED** the parent repo (e.g., `2.4.1 -> 2.4.2`), Wave `k+1` consumers bump `<parent>` to `2.4.2`, transitively subsume downstream CVEs across 2–3 tiers with `0` extra child pins, and print an explicit **Upstream PR / Release Merge Order** notice in `HUMAN_REVIEW_REPORT.md` (*merge & publish upstream parent PR to Nexus first*).
    - If Wave `k` was **BLOCKED_MAJOR / BLOCKED_NO_FIX / FAILED**, Wave `k+1` consumers dynamically lock `<parent>` and apply only compatibility-guarded cohesive family overrides.
- **Eager 90% CPU & Memory Headroom + AIMD Concurrency Governor:** Automatically maximizes parallelism from live CPU cores and free RAM (`--concurrency auto`, reserving only **10%** CPU/RAM by default / min `512 MB` / ceiling `32`, configurable via `--reserve-ratio`, sizing per-worker memory `256 MB` static / `768 MB` Node-Python build / `1,536 MB` JVM build), dynamically scales down mid-wave under memory pressure (`HEADROOM_THROTTLE_DOWN`) or Nexus `429`/5xx throttles, and eagerly ramps back up `+1` on every healthy completion. All checkouts & builds default to the **`main`** branch (`--base-branch main`).

### Scenario G — 5-Layer Fail-Closed Reachability & Runtime Telemetry (`--runtime-trace`)
- To eliminate false `UNREACHABLE` verdicts, reachability always scans non-code configs/templates (Spring XML/YAML/SPI, Jinja2 HTML), propagates across files via `repo-map.json`, checks dynamic loaders/deserialization/framework auto-config, optionally invokes `jdeps`/`govulncheck` (`--native-reachability`), and ingests empirical runtime traces (`--runtime-trace jvm-classload.log`).
- Any KEV or deserialization CVE on an imported library fails closed unless runtime telemetry proves 0 loads; pass `--prefer-minor-over-vex` to favor safe Track C minor upgrades over static OpenVEX attestations.
- Before closing a session, run `cli.mjs check-completion --target <repoDir>` (deterministic Stop-Hook) to verify all CVEs have reached a valid terminal phase, real native builds passed (`STOP-003`), and all Markdown reports pass strict GFM lint.

### Scenario H — v5.2 Distillation Flywheel, Live Watchdog Inbox, DLQ Cluster Triage & Grounded Governance Briefs
- **1-Call Composite Verification & Sealing:** After LLM test synthesis, seal tests atomically with `foss_test_gen(action: "verify-and-seal")` (native baseline + `GR-010v2` structured comments + confidence `>= 80%` + `P12` mutant check + SHA-256 seal), and verify remediated code in 1 call via `foss_audit(action: "verify-all")` + `cli.mjs ci-gate`.
- **Distill Verified Track D Migrations for Repos #2..#500 (`0` LLM Tokens):**
  ```bash
  node packages/cyber-core-harness/cli.mjs distill-codemod --payload repo1-diff.json --db-path /mnt/cyber-data/foss-ledger.sqlite
  ```
  Replays the candidate declarative JSON rule (0 `eval()`) against Repo #1's clean pre-patch files to prove exact equivalence before saving into `verified_codemods`; subsequent repos execute it automatically at `0` tokens.
- **Cluster Pending DLQ Failures & Push Live Tier-2 Watchdog Control Patches:**
  ```bash
  node packages/cyber-core-harness/cli.mjs dlq triage-clusters --db-path /mnt/cyber-data/foss-ledger.sqlite
  node packages/cyber-core-harness/cli.mjs watchdog-inbox enqueue --run-id <runId> --payload patch.json --db-path /mnt/cyber-data/foss-ledger.sqlite
  ```
- **Draft Zero-Arithmetic Banking Briefs & Triage PR Review Comments:**
  ```bash
  node packages/cyber-core-harness/cli.mjs draft-brief --type SERVICENOW_CHG --evidence repo-evidence-package.json
  node packages/cyber-core-harness/cli.mjs pr-triage --payload pr-comments.json --db-path /mnt/cyber-data/foss-ledger.sqlite
  ```

### Scenario I — v6.0 Supply-Chain Defense, CISA SSVC, 0-Token ABI Diff, Cryptographic Attestations & Model-Swap Evals
- **Built-in P0 Supply-Chain Defenses (On by Default):** Untrusted target repo builds automatically run under a sanitized subprocess environment (VCS/LLM/cloud/IQ secrets stripped), npm lockfile syncs suppress lifecycle scripts (`--ignore-scripts`), and Nexus candidate selection enforces a **72-hour release-age cooldown** (automatically bypassed for active **CISA KEV** CVEs).
- **Prioritize with CISA SSVC & Prove Zero ABI Breakage at `0` Tokens:**
  ```bash
  node packages/cyber-core-harness/cli.mjs ssvc --kev --epss 0.92 --cvss 9.8 --tier 1 --public
  node packages/cyber-core-harness/cli.mjs abi-diff --old old-api.txt --new new-api.txt --call-sites call-sites.json
  ```
- **Emit Auditor-Grade CycloneDX 1.6 CDXA + Signed in-toto DSSE Attestations & Export OpenRewrite YAML:**
  ```bash
  node packages/cyber-core-harness/cli.mjs attest --app hk-payments-core --commit abc1234 --build-verified --cdx-out cdx-1.6.json --out remediation.intoto.jsonl --ephemeral-ed25519
  node packages/cyber-core-harness/cli.mjs export-openrewrite --rule distilled-rule.json --out rewrite.yml
  ```
- **Gate Model/Prompt Upgrades Before Production Rollout (`eval`):**
  ```bash
  node packages/cyber-core-harness/cli.mjs eval --db-path /mnt/cyber-data/foss-ledger.sqlite
  ```
  Exits `0` only when all 4 promotion gates (`pass@1 >= 85%`, Policy Fence violations `<= 5%`, `P12` mutant kill `>= 90%`, avg cost `<= $0.15/CVE`) pass.

### Scenario J — v7.0 3-Tier PR-Ready `/workspace/{repoSlug}` Delivery, Excel `.xlsx` Breakdowns & Extreme Compression
- **Generate Isolated 3-Tier PR-Ready Packages under `/workspace/{repoSlug}`:**
  ```bash
  node packages/cyber-core-harness/cli.mjs tiered-package \
    --payload repo-tiered-input.json \
    --workspace-root /workspace
  ```
  - **Tier 1 (`tier-1-quick-wins/`):** Dead removals + minor/patch upgrades + `TIER_1_QUICK_WINS_REPORT.md` (with `Fully Qualified Package Name | Type | Upgrade | Change` table) + isolated `tier-1-build.log`.
  - **Tier 2 (`tier-2-track-d-major/`):** **Bundles all Tier 1 fixes** + Track D major upgrades, retired-method fixes, call-site line-level surrounding code, library failure modes, repo Confluence architecture info, richly commented tests, and isolated `tier-2-build.log`.
  - **Tier 3 (`tier-3-track-e-nofix-eol/`):** **Bundles all Tier 1 fixes ONLY (excludes Tier 2)** + remove/replace analysis, deployable virtual-patch shims, richly commented seam tests, and isolated `tier-3-build.log`.
  - **Table-Format Structured Reports, Excel & Extreme Compression:** Every Markdown report inside `/workspace/{repoSlug}` uses GFM Markdown tables to explain all dependency/code changes, affected files/call-sites, rationale, and verification gates; emits `{repoSlug}-cve-breakdown.xlsx` (7 sheets including `quick-wins-external` & `track-D-external`) and `EXECUTIVE_CVE_BREAKDOWN.xlsx`, compresses `/workspace/{repoSlug}` with extreme compression (`tar.xz -9e` -> `tar.zst --ultra -22` -> `tar.gz level 9`), verifies magic bytes in memory (**no `archive.sha256` sidecar written**), and removes the uncompressed directory to save disk space (pass `--keep-uncompressed` to retain it during debugging).
- **Generous Activity-Aware Timeouts:** Default build timeouts start at 15–20 min (`30` min per portfolio app, scaling up to `60` min while live stdout/stderr progresses). Override via `FOSS_BUILD_TIMEOUT_MS` / `FOSS_APP_TIMEOUT_MS` or let the dynamic OODA loop issue `PIVOT_EXTEND_BUILD_TIMEOUT` automatically.

---

## 5. Enforced Guardrail Reference (`GR-001`–`GR-010v2`, `STOP-003`)

| Rule | Scope | Deterministic Enforcement (`@hkbank/opencode-foss-guardrail`, Copilot Hook & `cli.mjs ci-gate`) |
| :--- | :--- | :--- |
| `GR-001` | Session | Blocks manifest/source edits before `BASELINE_LOCKED` (and blocks direct LLM tampering with `.foss-remediator/state.json` & `audit-log.jsonl`) |
| `GR-002` | Session | Test-Integrity Lock — blocks modifying or deleting sealed baseline test files (even during quarantine recovery) |
| `GR-003` | Global | Blocks `-DskipTests`, `-Dmaven.test.skip`, `-DskipITs`, `--no-verify`, `git commit -n`, `git push --force`, `gradle -x test`, deleting `.foss-remediator` |
| `GR-004` | Global | Blocks reading/leaking secrets, keystores, and prod configs (`.env`, `*.jks`, `*.p12`, `*.key`, `application-prod*`); requires raw secret redaction before any `secret-hygiene` triage |
| `GR-005` | Session | Enforces minimal-impact diff budget (`maxNonTestFiles <= 5`, `maxNetLines <= 150`, including newly created untracked non-test files) |
| `GR-006` | Session | Appends every tool call, guardrail block, and quarantine event to `.foss-remediator/audit-log.jsonl` |
| `GR-007` | Session | Blocks Track D major-upgrade edits until `impactAssessed` is recorded |
| `GR-008` | Session | Blocks Track E no-fix code edits until `humanApprovedPlan: true` is explicitly recorded |
| `GR-009` | Session | Blocks manifest upgrades targeting release lines with `< 3` months (`90` days) remaining OSS EOL across manifests, OODA pivots, and recovery actions |
| `GR-010v2` | Session / CI | Blocks static/boilerplate test templates (`STATIC_TEMPLATE_FORBIDDEN`) and enforces LLM-synthesized, call-site-traceable tests with 6-tag structured developer rationale comments (`CVE`, `Call-Site`, `Return-Contract`, `Failure-Mode`, `Principles`, `Rationale`), confidence `>= 80%`, `P12` call-site mutant kill, and 8-check `cli.mjs ci-gate` parity |
| `STOP-003` | Session / Stop Hook | **BLOCK:** Prohibits completing or marking `prReady` on static-only or failed-build runs after manifest/source edits; requires real native build + test execution evidence |
