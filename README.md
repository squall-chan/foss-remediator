# Polyglot Minimal-Impact FOSS Vulnerability Remediator

**Author:** Squall Chen

A banking-grade, **zero-code polyglot** FOSS vulnerability remediation framework, **portable Agent Skill (`agentskills.io`)**, and **global Guardrail Plugin / MCP Server** for **OpenCode v2.5+**, **OpenCode v1.19.x**, and **VS Code GitHub Copilot**.

Built for regulated enterprise teams (HKMA SPM **TM-G-1** / **C-RAF**, OWASP A03, NIST SSDF) who need to remediate CVEs in low-test, naive-MVC applications **with minimal impact, high test confidence, zero big-bang refactoring, and zero files copied into target application repos**.

---

## How It Works (60-Second Overview)

```mermaid
flowchart LR
    CSV["Enterprise CI CSV<br/>(github_url, cve_id,<br/>sonatype_iq_report)"] --> PLAN["Adaptive DAG Wave Planner<br/>(portfolio-plan / portfolio-run)<br/>Pre-scan Parent BOMs & AIMD Governor"]
    PLAN --> W0["Wave 0 (Full Parallelism)<br/>Upstream Parent BOMs +<br/>Independent React / Python / Java Apps"]
    W0 -->|"Propagate UPGRADED (2.4.2)<br/>or BLOCKED_MAJOR / NO_FIX"| W1["Wave 1+ (Downstream Consumers)<br/>Parent Bump + Child Subsumption OR<br/>Compatibility-Guarded Family Overrides"]
    W0 --> MAN["Per-App Reports &<br/>app-results/*.json"]
    W1 --> MAN
    MAN -->|"Retry failed apps only<br/>(portfolio-retry)"| AGG["Standalone Aggregation<br/>(portfolio-aggregate)"]
    AGG --> EXEC["EXECUTIVE_PORTFOLIO_SUMMARY.md<br/>Criticality · Trend · DAG · Tickets"]
```

1. **Internal Sonatype IQ-First Triage -> Multi-Nexus Reconciliation -> Never Stop Midway:** During daily build-time scanning and remediation, the harness triages safe versions **inside your internal Sonatype IQ Server first** (Component Remediation API v2 -> `INTERNAL_SONATYPE_IQ_VERIFIED`, requiring **zero outbound internet access**), falling back in parallel to external reliable sources (**OSV.dev**, **NVD**, **CISA KEV**, **FIRST EPSS**) only if IQ is unreachable (`> 10s`) or lacks fix versions. Candidate versions are then reconciled concurrently against **all available Nexus / Artifactory registries** (`--nexus-urls` / `NEXUS_URLS`, conservatively honoring any quarantine flag). Even if a library is quarantined or a build fails, execution **never stops midway** — it completes best-effort minor/patch quick wins first, then major upgrades with complementary test cases & deep-dive analysis, then no-fix proposals with complementary seam tests.
2. **Quick Wins First, Scrutiny Second — Reports Always Generated:** Regardless of whether the build succeeds, fails, or hits a Nexus quarantine, every application **always** generates a concise `HUMAN_REVIEW_REPORT.md` (documenting the exact **`Build Status`**, with Quick Wins upfront and Scrutiny later) plus per-CVE `DEEP_DIVE.md` reports showing the external-advisory vs. Nexus comparison.
3. **Parallel by Default, Adaptive DAG Waves When Parent BOMs Exist:** Feed a full-inventory CSV across dozens of applications. The harness pre-scans manifests (`portfolio-plan`) — **running all applications in full parallel (`PARALLEL_SINGLE_WAVE`) when there are no Parent BOM dependencies**, and automatically switching to **Adaptive DAG Waves (`ADAPTIVE_DAG_WAVES`)** when Parent POM / imported BOM / shared library dependencies exist (running upstream Parent BOMs + independent apps in Wave 0, then propagating Wave `k` outcomes to Wave `k+1` consumers with AIMD concurrency control). It also auto-queries **`sonatype_iq_report`**, discovers **`Agent.md` / Confluence** SDLC processes, isolates partial failures in `<outDir>/app-results/`, retries only failed apps (`portfolio-retry`), and aggregates separately (`portfolio-aggregate`) into `EXECUTIVE_PORTFOLIO_SUMMARY.md`.

---

## Documentation Hub

| Guide | What You Will Learn |
| :--- | :--- |
| **[End-to-End Operational Workflow (SOP)](docs/workflow/remediation-workflow.md)** | Step-by-step Phase 0–6 playbook, where to find every report, Sonatype IQ + Confluence SDLC + Nexus Quarantine playbooks, exact commands, and guardrail table (`GR-001`–`GR-009`). |
| **[Installation, Setup & Uninstallation Guide](docs/INSTALLATION.md)** | Plain-English guide for OpenCode v2.5+, OpenCode v1.19.x, VS Code Copilot, and pure-Markdown Skill CLI; mounting an external SQLite folder in sandboxes (`--db-path` / `FOSS_LEDGER_DB_PATH`); `Agent.md` internal Sonatype IQ setup; restricted-environment proxies; and clean uninstallation. |
| **[Background & Architecture Design](docs/ARCHITECTURE.md)** | Why naive upgrades/refactoring fail, 2-part global packaging (Portable Skill vs. Deterministic Guardrails), zero-code polyglot registry, structural blast-radius scoring, 6-dimension confidence math, and the independent review agent. |
| **[6-App Polyglot Enterprise E2E Case](examples/enterprise-portfolio-e2e/README.md)** | Full multi-app intake CSV mixing Java Spring Boot, React.js, and Python Flask with shared + unique CVEs, Sonatype IQ, Confluence SDLC, partial failure retry, and Nexus quarantine recovery. |
| **[Industry Research Foundation](docs/research/2026-12-11-foss-remediation-industry-research.md)** | Industry benchmarks (OpenVEX, Reachability, Feathers Characterization & Seams, Pact, ISTQB RBT/EP/BVA, SWE-agent ACI). |

---

## Key Capabilities

- **Zero-Code Polyglot Support:** Ships **9 built-in declarative ecosystems** (`java-maven`, `java-gradle`, `node-npm`, `python-pip`, `go-mod`, `rust-cargo`, `dotnet-nuget`, `ruby-bundler`, `php-composer`) in [`adapters/registry.json`](adapters/registry.json) + CycloneDX/SPDX SBOM fallback + `<repo>/.foss-remediator/ecosystem.json` for any custom language without writing JavaScript code.
- **Multi-Platform Native Support (Zero Repo Pollution):** One zero-dependency core engine powers **OpenCode v2.5+** (`@opencode/plugin`), **OpenCode v1.19.x** (`@opencode-ai/plugin`), **VS Code GitHub Copilot** (stdio MCP server + deterministic `PreToolUse`/`PostToolUse` hooks + `.agent.md`/`.prompt.md`), and any `agentskills.io` agent or CI pipeline.
- **5-Track SemVer Minor-First + `>= 3`-Month EOL Routing:**
  - **Track A (Quick Win):** Unreachable symbol -> OpenVEX v0.2.0 `not_affected` (**0 code edits**).
  - **Track B (Quick Win):** Unused dead dependency -> baseline lock & safe removal.
  - **Track C (Quick Win — Try First):** Latest EOL-safe (`>= 90` days) same-major minor/patch upgrade.
  - **Track D (Scrutiny):** Major version jump -> mandatory coverage/impact deep-dive (`GR-007`) + 6-dimension confidence test suite (`>= 80%`) before editing.
  - **Track E (Scrutiny):** No upstream fix / all fixes `< 90` days EOL -> 5-option architectural proposal pausing cleanly at `PROPOSAL_READY` (`GR-008`).
- **Concise Reports + Linked Deep Dives (Strict GFM Validated):** Every app emits an ~80-line, junior-friendly `HUMAN_REVIEW_REPORT.md` (Quick Wins upfront, Scrutiny later) with clickable links to per-CVE `DEEP_DIVE.md` files (blast radius score, concrete execution code paths, Mermaid diagrams, FMEA tables, **7 testing principles including Mock Object Isolation & Interaction Verification**, and `PASS/GAP` confidence breakdown).
- **Internal Sonatype IQ-First Intel Triage & Multi-Nexus Reconciliation:** Triages remediation versions **inside your internal Sonatype IQ Server first** (via embedded build-time IQ remediation + Component Remediation API v2 -> `INTERNAL_SONATYPE_IQ_VERIFIED`, zero outbound internet needed), with automatic 10s fallback to parallel external sources (**OSV.dev**, **NVD**, **CISA KEV**, **FIRST EPSS**) only when IQ is unreachable or lacks a fix, then reconciles concurrently across **one or multiple internal Nexus / Artifactory registries** (`--nexus-urls` / `NEXUS_URLS`), fail-safe excluding any quarantined version.
- **Strict Private Cyber Core Harness vs. Pure-Markdown External Skills (`cyber-core.mjs`, `packages/cyber-core-harness/`, `packages/foss-remediator-skill/`, `packages/skills/`):** Keeps the reusable orchestration, DAG, guardrail, and SQLite ledger engine strictly inside the **private Core Harness** (`packages/cyber-core-harness/`), while external skills (`packages/foss-remediator-skill/`, `packages/skills/secret-hygiene-skill/`) are **100% pure Markdown (`0` JS/TS code files)** safe to share externally. The versatile Core Harness equips multiple cyber skills (`foss-remediation`, `secret-hygiene`, or custom cyber tasks) onto the exact same daily runner, ledger, and query API.
- **v3 Zero-CVE-Input Daily Org Runs, Configurable Mounted SQLite Ledger & Cross-Agent Query (`sonatype-iq-scanner.mjs`, `ledger-store.mjs`, `daily-diff.mjs`):** Accepts a minimal `(git_repo_url, application_id)` catalog (supporting monorepos via `subpath`), resolves `sonatype_iq_server_url` from `Agent.md` (with `GR-004` secret hygiene checks), executes language-adapted build-time Sonatype IQ evaluations inside a dedicated `--iq-concurrency` semaphore, persists idempotent daily results into a **configurable-path zero-dependency SQLite WAL ledger (`--db-path` / `FOSS_LEDGER_DB_PATH` / `CYBER_LEDGER_DB_PATH` for externally mounted sandbox folders)** + immutable `snapshots/YYYY-MM-DD/` (`snapshot.json`, `findings.ndjson`, `daily-diff.json`, `manifest.sha256`) + atomic `latest/`, computes Day $T$ vs. Day $T-1$ diffs (`NEW_DISCLOSURE`, `NEW_DEPENDENCY_COMMIT`, `RESOLVED`, `SEVERITY_OR_KEV_ESCALATED`, `BUILD_REGRESSED`), and exposes read-only **`foss_query`** MCP (`FOSS_MCP_ROLE=reader`) & CLI `query` tools for external apps and other AI agents.
- **NEVER Static-Only Verification — Mandatory Best-Effort Real Build With Evidence & Live Progress Heartbeat (`progress-logger.mjs`, `STOP-003`):** Real native build & test verification (`verifyBuild = true` by default) runs on every application (`mvnw clean test`, `npm test && npm run build`, `pytest`, or custom profile commands), recording concrete exit codes, durations, and log paths as evidence in `state.json`, `HUMAN_REVIEW_REPORT.md`, and `EXECUTIVE_PORTFOLIO_SUMMARY.md` (`prReady = false` whenever a build does not pass). Parallel runs stream real-time per-app stage logs and periodic **`[ALIVE]` liveness heartbeats** (every 5s showing active workers, stage, elapsed time, and free RAM) to `stderr` and `<outDir>/portfolio-run.log` without corrupting JSON `stdout`.
- **Default `main` Branch Checkout, Event-Driven DAG & SOTA Speed/Token Engineering (`exec-async.mjs`, `repo-manager.mjs`, `portfolio-scheduler.mjs`, `perf-cache.mjs`):** Always checks out and builds from **`main`** by default (`--base-branch main`, optional `--mirror-dir` bare Git mirror pool + copy-on-write reflinks). Uses non-blocking async builds/clones (with Maven `-T 1C` & file-lock sync context), **zero-barrier Event-Driven DAG scheduling** with Critical-Path (HEFT) priority, speculative downstream pre-cloning, live **CPU & memory headroom concurrency (`--concurrency auto`)** with heterogeneous per-repo RAM accounting, linear $O(N)$ `repo-map.json` + single-pass `RepoScanContext`, single-flight coalescing + FIRST EPSS batch queries + persistent TTL disk cache, **CAS unchanged-app skipping (`--cas-cache`)**, **Shared-CVE Migration Playbook memoization (`<outDir>/playbooks/`)** + zero-token AST codemod hints (`OpenRewrite`/`jscodeshift`/`LibCST`), minified MCP/plugin payloads, role-scoped MCP schemas (`FOSS_MCP_ROLE`), and enclosing-block slicing.
- **Java Parent POM & BOM Cascade Architecture (`maven-bom-resolver.mjs`):** Parses `<parent>`, `<scope>import</scope>` BOMs, `<properties>`, and `<java.version>`; fail-closed blocks Track A/B on Parent/BOMs; runs **Two-Pass Parent-First remediation** with automatic **`SUBSUMED_BY_PARENT_UPGRADE`** child closure and stale override cleanup; enforces **Cohesive BOM Family Overrides** (`<jackson-bom.version>`, `<netty.version>`, `<tomcat.version>`, etc.) + **Spring Boot/JDK Compatibility-Boundary Gates** (blocking Spring 6 / Tomcat 10 / Logback 1.4 pins on Boot 2.7 / Java 11); and rolls up shared corporate parent escalations (`do NOT detach`) into a single deduplicated **`PLATFORM_PARENT_BOM_ESCALATION`** ticket.
- **Parallel Portfolio Orchestration, Targeted Retry & Executive Trends:** Runs applications in adaptive waves (`portfolio-run`), isolates failures via `<outDir>/app-results/*.json`, retries only failed apps (`portfolio-retry`), runs aggregation separately anytime (`portfolio-aggregate`), and outputs `EXECUTIVE_PORTFOLIO_SUMMARY.md` with criticality counts, multi-run burn-down trends (`portfolio-history.jsonl` + Mermaid chart), Adaptive DAG flowchart, Corporate Parent rollups, and shared cross-app CVEs.
- **Enterprise Integrations (Sonatype IQ, Confluence SDLC, Nexus/Artifactory, KEV/EPSS, Quarantine & Pre-Flight — All Fault-Tolerant Offline):**
  - Auto-queries external reliable sources (**OSV.dev**, **NVD**, **CISA KEV**, **FIRST EPSS**) and `sonatype_iq_report` CSV columns once per report (zero hardcoded URLs: preserves custom internal hosts/ports/subpaths or accepts `--iq-url` / `SONATYPE_IQ_URL`), reconciling against **Sonatype Nexus, JFrog Artifactory, Maven XML, npm JSON, or PyPI Simple** mirrors with an optional **72h supply-chain release-age cooldown**. If Sonatype IQ is unreachable within **10 seconds**, an origin circuit breaker trips and automatically fails over to external reliable intel sources (or pre-fetched `--intel-dir` bundles via `prefetch-intel` + `--offline` in air-gapped sandboxes).
  - **5-Layer Fail-Closed Reachability Engine (`native-reachability.mjs`):** Eliminates false `UNREACHABLE` verdicts via non-code asset scanning (Spring XML/YAML/properties/`META-INF/services`, Jinja2/HTML templates), cross-file `repo-map` wrapper/re-export propagation, universal dynamic-loading/deserialization & framework auto-configuration guards, optional `jdeps`/`govulncheck`/external-tool union, and **Layer 5 runtime telemetry verification** (`--runtime-trace` for JVM `-Xlog:class+load`, JVM agent, eBPF, `sys.modules`) + `--prefer-minor-over-vex` & KEV fail-closed gating.
  - Supports **direct and transitive dependency overrides** (`<dependencyManagement>`, npm/pnpm `overrides`, pip transitive constraints).
  - Discovers `Agent.md` / `AGENTS.md` / `.github/copilot-instructions.md` and connects to internal **Confluence** (PAT, Basic auth, Confluence MCP, or offline cache) to align SDLC gates.
  - Detects internal **Nexus Firewall / JFrog Xray `403` Quarantined Baselines** (`record-quarantine`), unblocking Quick Wins safely under sealed tests (`GR-002`) while keeping `GR-007`/`GR-008` strictly enforced on Tracks D/E.
  - Archives immutable point-in-time executive reports (`<outDir>/runs/<runId>/EXECUTIVE_PORTFOLIO_SUMMARY.md`), exports ready-to-import **Jira/ServiceNow tickets** (`tickets-export.json`/`.csv`), supports `--verify-build` & `--use-worktree`, and provides a deterministic completion Stop-Hook (`check-completion`).
- **Deterministic Guardrails (`GR-001`–`GR-009`) + Independent Review Agent:** Enforces hard pre/post tool blocks outside the LLM loop, writes tamper-evident `.foss-remediator/audit-log.jsonl`, and includes `/foss-review-brief` (`foss-review-summarizer`) for a fresh read-only 60-second audit brief.

---

## 3-Step Quickstart

```bash
# 1. Build all 4 distribution packages from the single source of truth
npm run build:packages

# 2. Run all 114 automated unit, polyglot, guardrail, fail-closed reachability, Parent BOM, event-driven DAG, CPU/RAM headroom, mandatory build-verification, live progress/heartbeat, v3 daily IQ discovery/mounted SQLite WAL ledger/internal IQ-first triage/multi-skill core, SOTA parallelism/caching/token, IQ sandbox failover, parallel advisory/multi-Nexus, KEV/EPSS, transitive, Sonatype IQ, Confluence, quarantine & E2E tests
npm test

# 3. Install globally once (choose your platform — ZERO files added to app repos)
node scripts/install-global.mjs --target opencode-v2     # OpenCode v2.5+
node scripts/install-global.mjs --target opencode-v1     # OpenCode v1.19.x
node scripts/install-global.mjs --target vscode-copilot  # VS Code GitHub Copilot (MCP + Hooks + Agents)
node scripts/install-global.mjs --target all             # OpenCode v2 + VS Code Copilot together
```

### Common Commands (OpenCode / VS Code Copilot / Standalone Skill CLI)

| Goal | OpenCode / Copilot Command | Standalone Skill CLI (`cli.mjs`) |
| :--- | :--- | :--- |
| Pre-flight restricted environment check | `/foss-preflight` | `cli.mjs preflight --target <repo>` |
| Load `Agent.md` & Confluence SDLC context | `foss_audit` (`action: "sdlc-context"`) | `cli.mjs sdlc-context --target <repo>` |
| Single-app full remediation (Phases 1–5) | `/foss-run .` | `cli.mjs triage` -> `impact` -> `gen-tests` -> `remediate` -> `verify` -> `review-report` |
| Plan adaptive DAG waves & CPU/RAM concurrency | `cli.mjs portfolio-plan --csv <inventory.csv>` | `cli.mjs portfolio-plan --csv <inventory.csv> --repo-map <map.json> --concurrency auto` |
| v3 Org-wide daily run (zero CVE input, internal IQ discovery & triage) | `foss_query` / Core CLI | `cli.mjs daily-run --catalog <org-repos.csv> --db-path /mnt/cyber-data/foss-ledger.sqlite [--data-dir /mnt/cyber-data] [--task foss-remediation\|secret-hygiene] [--prune-workspaces]` |
| Cross-agent / external app read-only ledger query | `foss_query` (`FOSS_MCP_ROLE=reader`) | `cli.mjs query latest-by-app\|daily-diff\|trend\|search-cve --db-path /mnt/cyber-data/foss-ledger.sqlite` |
| Inspect equipped pure-Markdown skills & cyber tasks | `foss_query` (`list-skills` / `list-tasks`) | `cli.mjs skills` |
| Adaptive multi-app portfolio run (`main` default) | `/foss-portfolio <inventory.csv>` | `cli.mjs portfolio-run --csv <inventory.csv> --out-dir <dir> [--base-branch main] [--concurrency auto] [--cas-cache] [--mirror-dir <dir>]` |
| Retry only failed app(s) after a partial run | `foss_sca` (`action: "portfolio-retry"`) | `cli.mjs portfolio-retry --csv <inventory.csv> --out-dir <dir>` |
| Run executive aggregation separately later | `foss_sca` (`action: "portfolio-aggregate"`) | `cli.mjs portfolio-aggregate --out-dir <dir>` |
| Query reliable external CVE fix sources | `foss_sca` (`action: "advisory-lookup"`) | `cli.mjs advisory-lookup --cve <CVE> [--live]` |
| Compare reliable fixes vs. internal Nexus versions | `foss_sca` (`action: "nexus-check"`) | `cli.mjs nexus-check --cve <CVE> --pkg <pkg> --installed <ver>` |
| Pre-fetch IQ + OSV/NVD/KEV + Nexus intel outside sandbox | `cli.mjs prefetch-intel --csv <inventory.csv>` | `cli.mjs prefetch-intel --csv <inventory.csv> --out-dir .foss-intel [--nexus-url <url>]` |
| Query a Sonatype IQ report directly | `foss_sca` (`action: "iq-query"`) | `cli.mjs iq-query --report <url-or-json> [--cve <CVE>]` |
| Record Nexus Firewall baseline quarantine | `foss_state` (`action: "record-quarantine"`) | `cli.mjs record-quarantine --target <repo> --cve <CVE> --log <err>` |
| Independent read-only 60-sec review brief | `/foss-review-brief` | Run `foss-review-summarizer` agent |

---

## Where to Find Your Reports

| Audience / Scope | File Location | What It Contains |
| :--- | :--- | :--- |
| **Senior Leadership / CISO** | `<outDir>/EXECUTIVE_PORTFOLIO_SUMMARY.md` | Remaining open items by criticality (`CRITICAL`/`HIGH`/`MEDIUM`/`LOW`), multi-run burn-down trend + Mermaid chart, Shared Cross-App CVEs, Nexus quarantine blockers, and clickable links to every app report. |
| **BI / InfoSec / Ticketing Exports** | `<outDir>/portfolio-report.csv`, `portfolio-metrics.json`, `portfolio-history.jsonl`, `execution-plan.json`, `tickets-export.json`/`.csv`, `runs/<runId>/` | Machine-readable CVE ledger, dashboard JSON, append-only trend snapshots, Adaptive DAG wave plan, Jira/ServiceNow tickets (including deduplicated `PLATFORM_PARENT_BOM_ESCALATION`), and immutable per-run executive archives. |
| **App Developers (Quick Wins + Scrutiny)** | `<repo>/.foss-remediator/evidence/HUMAN_REVIEW_REPORT.md` | 60-second review report: **Section 1 Quick Wins** upfront, **Section 2 Scrutiny** later, SDLC/Confluence alignment, confidence guide, and links to every deep dive. |
| **Architects / QA / AppSec Deep Dive** | `<repo>/.foss-remediator/evidence/<CVE-ID>/DEEP_DIVE.md` | Full blast radius, concrete code paths, Mermaid call graph, FMEA, Sonatype IQ intelligence, Nexus quarantine recovery plan, 6 testing principles, and `PASS/GAP` confidence dimensions. |
| **Track-Specific Artifacts** | `<repo>/.foss-remediator/evidence/<CVE-ID>/` | `COVERAGE_IMPACT_AND_TEST_PROPOSAL.md` (Track D), `REMEDIATION_PLAN_PROPOSAL.md` (Track E), `TEST_GENERATION_PLAN.md`, `<CVE>.openvex.json` (Track A), `PR_DESCRIPTION.md`, `SUMMARY.md`, `bundle.json`. |

---

## Runnable Polyglot Examples Included

| Example | Ecosystem | CI CSV Input | Highlights |
| :--- | :--- | :--- | :--- |
| [`examples/enterprise-portfolio-e2e/`](examples/enterprise-portfolio-e2e/README.md) | **6 Apps:** Java Spring Boot (×2) + React.js (×2) + Python Flask (×2) | [`enterprise-intake.csv`](examples/enterprise-portfolio-e2e/enterprise-intake.csv) | 24 findings (6 Shared + 12 Unique CVEs), Sonatype IQ, `Agent.md` + Confluence SDLC, partial failure retry, standalone aggregation & Nexus quarantine scenario |
| [`examples/java-springboot-remittance/`](examples/java-springboot-remittance/) | Java 17 / Spring Boot 3.2 (Maven) | [`sample-ci-scan-report.csv`](examples/sample-ci-scan-report.csv) | Live OpenCode v2 E2E verified: 5 Tracks A–E, 33/33 Maven tests, 2 files / 28 lines |
| [`examples/react-remittance-portal/`](examples/react-remittance-portal/) | React 18 / Vite / Vitest (npm) | [`sample-react-ci-scan-report.csv`](examples/sample-react-ci-scan-report.csv) | Live OpenCode v2 E2E verified: 5 Tracks A–E, 28/28 Vitest + Vite build |
| [`examples/python-flask-remittance/`](examples/python-flask-remittance/) | Python 3 / Flask / pytest (pip) | [`sample-python-ci-scan-report.csv`](examples/sample-python-ci-scan-report.csv) | Live OpenCode v2 E2E verified: 5 Tracks A–E, 39/40 pytest (1 Track E gate) |

Run the automated Java E2E demo locally anytime:

```bash
npm run demo
```

---

## Repository Structure

```text
foss-remediator/
├── packages/
│   ├── foss-remediator-skill/            # Pure-Markdown external agentskills.io Skill (SKILL.md + references ONLY, 0 JS code)
│   ├── skills/secret-hygiene-skill/      # Pure-Markdown second Cyber Skill demonstrating multi-skill core versatility
│   ├── cyber-core-harness/               # Private Cyber Core Harness (@hkbank/cyber-core-harness: CLI + MCP + SQLite WAL Ledger)
│   ├── opencode-foss-guardrail/          # Global OpenCode v2.5+ Plugin (@hkbank/opencode-foss-guardrail)
│   ├── opencode-v1-foss-guardrail/       # Global OpenCode v1.19.x Plugin (@hkbank/opencode-v1-foss-guardrail)
│   └── vscode-copilot-foss-remediator/   # VS Code GitHub Copilot (MCP + Hooks + Agents + Prompts + Skill)
├── adapters/
│   ├── registry.json                     # Zero-code declarative profiles for 9 ecosystems
│   ├── schema/adapter.schema.json        # Universal adapter contract
│   ├── java-maven/                       # Specialized Java/Maven adapter
│   ├── node-npm/                         # Specialized Node/React/Vitest adapter
│   ├── python-pip/                       # Specialized Python/Flask/pytest adapter
│   └── dotnet-nuget/                     # .NET/NuGet adapter
├── harness/
│   ├── cli.mjs                           # Language-agnostic deterministic CLI
│   ├── mcp-server.mjs & copilot-hook.mjs # Zero-dep stdio MCP server & VS Code Copilot Pre/Post hooks
│   ├── data/                             # Air-gapped CVE, EOL, and vulnerable-symbol catalogs (+ FOSS_CATALOG_DIR overlays)
│   ├── lib/                              # Core engine (generic-adapter, repo-map, sca-normalizer, test-generator, architectural-narrative, policy-engine, evidence-bundler, portfolio-orchestrator, portfolio-scheduler, maven-bom-resolver, intel-prefetch, advisory-lookup, nexus-registry, native-reachability, sonatype-iq, sdlc-context, nexus-quarantine, markdown-lint, env-preflight)
│   └── tests/                            # 114 automated Node unit, polyglot, fail-closed reachability, Parent BOM, event-driven DAG, CPU/RAM headroom, mandatory build, live heartbeat, v3 daily IQ discovery/mounted SQLite WAL/internal IQ-first triage/multi-skill core, SOTA optimization, IQ sandbox failover, multi-Nexus, guardrail & E2E tests
├── .opencode/                            # Source definitions for OpenCode v2 plugin, 6 agents, 10 commands, and skills
├── scripts/
│   ├── build-packages.mjs                # Syncs single source of truth into packages/
│   └── install-global.mjs                # Installs globally once (zero files added to target repos)
├── examples/                             # Standalone Java, React, Python apps + 6-app enterprise E2E case
└── docs/
    ├── ARCHITECTURE.md                   # Background & full architecture design
    ├── INSTALLATION.md                   # Step-by-step installation & restricted-environment guide
    └── workflow/remediation-workflow.md  # Phase 0–6 operational workflow SOP
```
