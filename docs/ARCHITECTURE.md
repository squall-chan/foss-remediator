# Background & Architecture Design — Polyglot Minimal-Impact FOSS Vulnerability Remediator

---

## 1. Background & Problem Statement

Global banks and regulated enterprises operate hundreds to thousands of internal and customer-facing applications built across heterogeneous stacks (Java/Spring Boot, React/TypeScript, Python/Flask/FastAPI, .NET, Go, Rust, Ruby, PHP). These applications rely heavily on Free and Open Source Software (FOSS) dependencies, yet many share three structural realities:

1. **Low Automated Test Coverage:** Legacy services and portals often ship with only minimal smoke tests or manual UAT scripts.
2. **Naive MVC / Tightly Coupled Codebases:** Business logic, serialization, and outbound HTTP calls sit directly inside controllers, services, or utility modules without clean Hexagonal / DDD port boundaries.
3. **Fear of Production Breakage:** Because teams lack regression safety nets, upgrading a major library version or removing an End-of-Life (EOL) dependency feels riskier than leaving the CVE open—creating chronic security backlogs and regulatory friction under **HKMA SPM TM-G-1** (Technology Risk Management) and **TM-C-1 / C-RAF** (Cyber Resilience Assessment Framework), **OWASP A03** (Software Supply Chain), and **NIST SP 800-218 (SSDF)**.

### Why Conventional Approaches Fail

| Approach | Why It Fails in Regulated Banking Apps |
| :--- | :--- |
| **Blind Dependabot / Renovate Auto-Bumps** | Breaks builds on major API changes, misses unsafe defaults that remain exploitable post-bump, and ignores imminent OSS EOL windows (e.g., upgrading to a release line expiring in 60 days). |
| **Big-Bang Architectural Refactoring** | Refactoring naive MVC into Hexagonal/DDD inside a security patch multiplies blast radius and regression risk, blocking CAB approval. |
| **Unconstrained AI Coding Agents** | Without hard guardrails outside the LLM reasoning loop, models under retry pressure will skip tests (`-DskipTests`), weaken failing assertions to fake a green build, read secrets/keystores, or bloat context windows by scanning entire repos. |

### The Solution Philosophy

**Remediate FOSS vulnerabilities with minimal impact, deterministic behavior-locking before any edit, zero big-bang refactoring, hard out-of-band guardrails, and clear human-review evidence—across any programming language without writing per-language code.**

---

## 2. Core Engineering Principles

1. **Minimal-Impact Containment (`GR-005`):** Strictly forbid unsolicited architectural refactoring inside a vulnerability patch. Constrain changes to the dependency manifest and affected local call sites (`<= 5` non-test files, `<= 150` net lines per CVE).
2. **Internal Sonatype IQ Server-First Intel Triage → Multi-Nexus Reconciliation → SemVer Minor-First + `>= 3`-Month EOL (`GR-009`):** Perform CVE fix triage **inside the internal corporate Sonatype IQ Server first** (reading build-time IQ remediation guidance and querying the internal Sonatype IQ Component Remediation API v2 -> `INTERNAL_SONATYPE_IQ_VERIFIED`, requiring **zero outbound internet access**). Only if internal Sonatype IQ is unreachable (`> 10s` circuit breaker) or lacks a fix version for a specific CVE does the harness fall back in parallel to external reliable sources (**OSV.dev**, **NVD**, **CISA KEV**, **FIRST EPSS**). Then reconcile candidate versions concurrently against **all available Nexus / Artifactory registries** (`--nexus-urls` / `NEXUS_URLS`, conservatively honoring any corporate quarantine), always selecting the latest EOL-safe (`>= 90` days) same-major minor/patch version first and rejecting imminent-EOL branches (e.g., skip Spring Boot `4.0.x` in favor of `4.1.x`).
3. **Fail-Closed Reachability Before Patching (5-Layer Engine + OpenVEX v0.2.0):** Static analysis alone can miss Spring XML/YAML/SPI wiring, Jinja2 templates, cross-file wrappers, or reflection sinks. The 5-layer fail-closed engine only permits Track A (`OPENVEX_NOT_AFFECTED`) or Track B (`DEAD_DEPENDENCY_REMOVAL`) when all layers clear; any ambiguity or KEV/deserialization risk without runtime telemetry proof fails closed to `POTENTIALLY_REACHABLE` so production is never exposed by a false `UNREACHABLE` verdict.
4. **Default `main` Branch Checkout & Build + CPU/Memory Headroom Adaptive Concurrency:** Always check out and build from the **`main`** branch by default (`--base-branch main`, with clean fallback if a legacy repo uses `master` or specifies a CSV `branch` column), isolating all edits on `foss-remediate/<runId>` without mutating `main`. Within a Maven repo, Parent POMs and `<scope>import</scope>` BOMs are always evaluated before child dependencies so same-major parent bumps subsume child CVEs and strip stale pins cleanly. Across a multi-repo portfolio, the pre-scan scheduler **runs all applications in full parallel (`PARALLEL_SINGLE_WAVE`) whenever there are no Parent BOM dependencies** (switching to **Adaptive DAG Waves** when Parent BOM edges exist), and **automatically maximizes concurrency based on live CPU and memory headroom** (`--concurrency auto`) to optimize speed while dynamically scaling down under RAM/CPU pressure or registry throttling.
5. **Context-Efficient Structural Source Mapping:** Index the repository once into `.foss-remediator/repo-map.json` outside the LLM and query centrality-ranked dependency slices strictly bounded to `<= 1,500` tokens. Compact build/test logs to `<= 80` lines (SWE-agent ACI discipline).
6. **Test-First Confidence, Mock Object Isolation & Test-Integrity Locking (`GR-001`, `GR-002`):** Generate and execute characterization / Golden Master / wire-seam tests against the *unmodified baseline* first, using **mock objects** as simulated stand-ins for external dependencies (databases, network APIs, file systems) so tests run deterministically offline, return predictable data, and verify how the code called those dependencies—while keeping the upgraded/replaced FOSS library itself real. Seal baseline tests and deterministically block any subsequent modification (`GR-002`).
7. **Zero-Code Polyglot Extensibility:** Drive language detection, manifest parsing, comment-stripped reachability, route extraction, and confidence scoring from a declarative JSON registry (`adapters/registry.json` + repo-local `.foss-remediator/ecosystem.json`), plus standard SCA formats (CSV, Trivy, OSV-Scanner, CycloneDX, SARIF).
8. **NEVER Static-Only Verification — Mandatory Best-Effort Real Build With Evidence (`STOP-003`) & Live Progress Heartbeat:** Static manifest or SCA parsing alone is **NEVER** sufficient to verify a CVE fix. Every application must attempt a **real native build and test execution** with best-effort (`verifyBuild = true` by default across CLI, MCP, and OpenCode plugins — e.g., `mvnw clean test`, `npm test && npm run build`, `pytest`, or profile build/test commands), recording concrete `buildEvidence` (exit code, duration, log file path, excerpt) in `state.json`, `audit-log.jsonl`, `HUMAN_REVIEW_REPORT.md`, and `EXECUTIVE_PORTFOLIO_SUMMARY.md`. If a build fails or hits Nexus quarantine, execution never stops midway, reports are still emitted, and `buildVerified` / `prReady` are explicitly marked `false` (no fake `STATIC_VERIFIED_NO_BUILD` pass). During parallel runs, real-time progress milestones and periodic **`[ALIVE]` liveness heartbeats** (default every 5s showing active workers, stage, elapsed time, and free RAM) stream to `stderr` and persist to `<outDir>/portfolio-run.log` so operators always have live visibility.
9. **Zero-CVE-Input Org-Wide Daily Build-Time Sonatype IQ Discovery, Internal IQ Intel Triage & Configurable Mounted SQLite Ledger (v3 Target Architecture):** Do **not** require pre-exported CVE IDs in the intake file—read only `(git_repo_url, application_id)` (plus optional `branch`, `subpath`, `org_unit`). Resolve the internal Sonatype IQ Server URL from `Agent.md` / `AGENTS.md` (with credentials strictly from env/Vault, never plaintext in Git), run language-adapted Sonatype IQ evaluation inside each repo's real build process (`clm-maven-plugin`, `nexus-iq-cli`, or CycloneDX SBOM REST scan), triage safe versions directly inside the internal Sonatype IQ Server first, and persist every daily run into a **configurable-path structured queryable ledger** (`--db-path` / `FOSS_LEDGER_DB_PATH` / `CYBER_LEDGER_DB_PATH` so sandboxed OpenCode/Docker runners mount an external persistent folder for `foss-ledger.sqlite` in WAL mode + immutable daily `snapshots/YYYY-MM-DD/` + `findings.ndjson` + atomic `latest/` pointer + Day $T$ vs. Day $T-1$ diff) consumable by dashboards, portals, and other AI agents via read-only `foss_query` MCP/CLI tools.

---

## 3. System Architecture Overview

The solution uses a **2-Part Global Distribution Architecture** (plus a CI gate backstop) so **zero remediation files are ever copied into target application repositories**—all run state and audit artifacts are isolated under `<target-repo>/.foss-remediator/`.

```mermaid
flowchart TB
    subgraph Inputs["Org-Wide Daily Inputs (Zero CVE IDs Required)"]
        CSV["Org Repo Catalog CSV / JSON<br/>(git_repo_url, application_id,<br/>optional: branch, subpath, org_unit)"]
        AGENTMD["Org / Repo Agent.md<br/>(sonatype_iq_server_url + Confluence SDLC)<br/>Credentials strictly via Env / Vault"]
        OV["Optional Legacy Ad-Hoc Mode<br/>(CVE CSV / Trivy / OSV / CycloneDX / SARIF)"]
    end

    subgraph GlobalInstall["Global Developer / CI Installation (Zero Files in App Repos)"]
        SKILL["Part 1: Portable Agent Skill<br/>(agentskills.io — SKILL.md + CLI)<br/>Works across OpenCode, Claude, Cursor, Codex"]
        PLUGIN["Part 2: OpenCode v2 Guardrail Plugin<br/>(@hkbank/opencode-foss-guardrail)<br/>Hard Hooks GR-001..GR-009 + 8 Pinned Tools"]
        REVIEWER["Independent Read-Only Review Agent<br/>(foss-review-summarizer)<br/>3-Lens Skeptical Audit -> 1-Page Brief"]
    end

    subgraph Core["Zero-Code Polyglot Engine (Node ESM, Zero Runtime Deps)"]
        SCHED["Adaptive DAG Wave Scheduler<br/>portfolio-scheduler.mjs (AIMD Concurrency +<br/>Cross-Wave Outcome Propagation)"]
        LOADER["Adapter Loader & Maven BOM Resolver<br/>adapters/registry.json + maven-bom-resolver.mjs<br/>+ optional .foss-remediator/ecosystem.json"]
        MAP["Structural Source Map<br/>repo-map.json (<=1,500 token slices)"]
        REACH["5-Layer Fail-Closed Reachability<br/>native-reachability.mjs (Assets, Call Graph,<br/>Dynamic/Framework, jdeps/govulncheck, Runtime Trace)"]
        TRIAGE["Advisory-First + Nexus Reconciliation<br/>OSV/NVD/KEV/EPSS + SemVer Minor-First + >=3m EOL"]
        TESTGEN["6-Dimension Confidence Test Generator<br/>& Readiness Scorer (>=80% gate)"]
        ORACLES["Verification Oracles, Evidence & Stop-Hook<br/>Golden Master, Blast Radius, OpenVEX, Tickets, Archives"]
    end

    subgraph TargetRepo["Target Application Repo & Queryable Daily Ledger"]
        APP["App Source & Real Native Build<br/>+ Build-Time Sonatype IQ Scan<br/>(Java, React, Python, Go, Rust, .NET, Custom)"]
        ARTIFACTS[".foss-remediator/evidence/<br/>HUMAN_REVIEW_REPORT.md + DEEP_DIVE.md<br/>+ OpenVEX + Proposals + audit-log.jsonl"]
        LEDGER["Structured Daily Ledger (Cross-Agent Queryable)<br/>foss-ledger.sqlite (WAL) + snapshots/YYYY-MM-DD/<br/>findings.ndjson + daily-diff.json + latest/ + foss_query MCP"]
    end

    CSV --> SCHED
    AGENTMD --> TRIAGE
    OV --> TRIAGE
    SKILL --> Core
    PLUGIN --> Core
    PLUGIN -->|"Deterministic Pre/Post Hooks"| APP
    Core --> APP
    ORACLES --> ARTIFACTS
    ORACLES --> LEDGER
    REVIEWER -->|"Read-Only Audit (Diff + Tests + Report)"| ARTIFACTS
```

---

## 4. Key Architectural Subsystems

### 4.1 Why 2-Part Global Packaging (Portable Skill + Deterministic Plugin)?

| Layer | Packaging Standard | Visibility | Responsibility |
| :--- | :--- | :---: | :--- |
| **Part 1 — Pure-Markdown External Skills** | `agentskills.io` (`packages/foss-remediator-skill/`, `packages/skills/secret-hygiene-skill/`) | **External / Shareable (0 JS/TS code)** | Pure Markdown (`SKILL.md` + `references/*.md`) encoding workflow, engineering principles, and cyber task metadata—safe to share externally without exposing internal harness code. |
| **Part 2 — Private Cyber Core Harness** | `@hkbank/cyber-core-harness` (`packages/cyber-core-harness/`) + OpenCode/Copilot plugins | **Private / Internal Core** | Versatile domain-agnostic cyber engine (`cyber-core.mjs`, DAG scheduler, build-time Sonatype IQ scanner, SQLite WAL ledger, daily diff, read-only `foss_query` MCP, deterministic `GR-001`..`GR-009` + `STOP-003` guardrails) that equips any pure-Markdown cyber skill (`foss-remediation`, `secret-hygiene`, custom tasks). |
| **Part 3 — CI PR Backstop** | `<cyber-core-harness>/cli.mjs` in CI pipeline | **Private / Deterministic** | Re-verifies blast radius, build evidence, confidence score, and SCA clearance before merge—protecting even non-OpenCode sessions. |

> **Why instructions alone are insufficient:** In live OpenCode runs, models under build-failure pressure have attempted to run `-DskipTests` (`GR-003`) or weaken sealed baseline tests (`GR-002`). The deterministic plugin hook intercepts and blocks these actions *before execution*, independent of model compliance.

### 4.2 Zero-Code Polyglot Adapter Layer

Onboarding a new language or framework requires **0 lines of JavaScript code**:

1. **Built-in Declarative Registry (`adapters/registry.json`):** Ships ready-to-use JSON profiles for **9 ecosystems** (`java-maven`, `java-gradle`, `node-npm`, `python-pip`, `go-mod`, `rust-cargo`, `dotnet-nuget`, `ruby-bundler`, `php-composer`).
2. **Single Generic Adapter (`harness/lib/generic-adapter.mjs`):** Parses manifests (`npm-json`, `composer-json`, `go-mod`, `cargo-toml`, `gradle-dsl`, `gemfile`, `csproj-xml`, `python-req`, custom `dependencyLineRegex`, or CycloneDX `bom.json`), performs comment-stripped reachability analysis, runs native test/build commands with ACI log compaction, and updates manifests cleanly.
3. **Repo-Local Custom Ecosystem Profile:** Any repository using an internal or niche language (e.g., Elixir, Scala, Swift) can drop a 15-line `.foss-remediator/ecosystem.json` file to gain full support instantly.
4. **Specialized Overrides:** Deep ecosystem adapters (`java-maven`, `node-npm`, `python-pip`) are automatically selected when present for richer features (e.g., Maven parent-POM property inheritance or `package-lock.json` co-consumer graphs).

### 4.3 Five-Track Remediation Decision Engine

Every CVE is routed deterministically in priority order:

| Priority | Track | Trigger Condition | Remediation Action | Guardrail |
| :---: | :--- | :--- | :--- | :--- |
| 1 | **Track A (`OPENVEX_NOT_AFFECTED`)** | Package imported, vulnerable symbol has 0 reachable call sites & 0 reflection sinks | Emit OpenVEX v0.2.0 (`vulnerable_code_not_in_execute_path`); **0 code edits** | Blocks premature edits |
| 2 | **Track B (`DEAD_DEPENDENCY_REMOVAL`)** | 0 code references & 0 transitive dependents | Seal baseline smoke test → remove unused dependency → verify build | `GR-001`, `GR-002` |
| 3 | **Track C (`MINOR_OR_PATCH_UPGRADE`)** | EOL-safe (`>= 90` days) fix exists in the **same major version line** | Lock baseline + exploit PoC → bump minor/patch → verify 4 oracles | `GR-001`, `GR-002`, `GR-009` |
| 4 | **Track D (`MAJOR_UPGRADE_DEEP_DIVE`)** | Only EOL-safe (`>= 90` days) fix requires a **major version jump** | Mandatory impact deep-dive + 6-dimension confidence tests → seal → minimal call-site update | `GR-007`, `GR-005`, `GR-009` |
| 5 | **Track E (`NO_FIX_REMEDIATION_PLAN`)** | No upstream fix even at latest version (or all fixes `< 90` days EOL) | Generate 5-option architectural proposal + seam/removal-proof tests → **pause at `PROPOSAL_READY`** | `GR-008` |

### 4.4 Architectural Blast Radius & Code-Path Reporting

Every generated report separates **Structural Blast Radius** from **Diff Blast Radius**:

- **Structural Blast Score Formula:**
  $$\text{Structural Blast Score} = (4 \times \text{DirectCallers}) + (1 \times \text{TransitiveCallers}) + (2 \times \text{ReachingEndpoints}) + (2 \times \text{CoConsumers}) + \text{SinkBase}$$
  - Risk Tiers: `LOW` (`<= 4`), `MEDIUM` (`<= 12`), `HIGH` (`<= 24`), `CRITICAL` (`> 24`).
- **Concrete Execution Code Paths:** Reverse-BFS traversal of `repo-map.json` emits exact `Entry Point -> Hops -> Sink (file:line)` chains, a Mermaid `flowchart LR` slice diagram, and an ecosystem-neutral **Failure Mode & Effect Analysis (FMEA)** table.
- **Change-Set Diff Blast Radius (`GR-005`):** Enforces `<= 5` non-test files and `<= 150` net changed lines, verifying zero sealed-baseline tampering.

### 4.5 Confidence Test Generation & Score Calculation

To give engineering and QA teams objective confidence before major upgrades (Track D) or EOL library removals (Track E), `harness/lib/test-generator.mjs` applies **7 industry-standard testing principles**:

1. **Characterization & Golden Master Testing** (*Michael Feathers, Working Effectively with Legacy Code*)
2. **Mock Object Isolation & Interaction Verification** (*Freeman, Mackinnon, Pryce, Walnes — Agile Alliance / OOPSLA*)
   - A **mock object** is a simulated stand-in for a real dependency (database, network API, file system, or message broker) used to isolate the code under test, return predictable data, and verify *how* your code called it (method, arguments, call count, and error handling).
   - **Rule for FOSS Remediation:** Mock **surrounding external dependencies** using framework-native test hooks (without refactoring naive MVC)—e.g., Spring `@MockBean` / Mockito `@Mock` + `verify(...)`, Vitest/Jest `vi.fn()`/`vi.mock()`, Python `unittest.mock.MagicMock`/`@patch` + `assert_called_once_with`, Go `gomock`, .NET `Moq`, PHPUnit `createMock()`, RSpec `double`—while keeping the **target FOSS library being upgraded or replaced real** so real API/runtime breaking changes are caught immediately.
3. **Boundary & Wire-Contract Seams** (*Feathers' Object/Protocol Seams* & *Consumer-Driven Contract Testing / Pact*)
4. **Risk-Based Testing (RBT)** (*ISTQB* & *NIST SSDF RV.1/RV.2*)
5. **Equivalence Partitioning & Boundary Value Analysis (EP/BVA)** (*ISTQB*)
6. **Negative Security & Clean-Removal Verification** (*OWASP ASVS* & *NIST SSDF PW.4*)
7. **Anti-Tautology & Test-Integrity Locking (`GR-002`)**

#### Confidence Score Formula

$$\text{Confidence Score (\%)} = \text{round}\left(\frac{\text{Satisfied Required Dimensions}}{\text{Total Required Dimensions}} \times 100\right)$$

- **Readiness Gate:** `READY` when **Confidence Score >= 80%** (each required dimension carries equal weight; missing dimensions are explicitly flagged as `GAP`).
- **Call-Site Coverage Ratio:** `Covered Affected Call-Site Files / Total Affected Call-Site Files`.
- **The 6 Verification Dimensions:**
  1. `BOUNDARY_HAPPY_PATH` — Nominal output parity on affected call sites / endpoints.
  2. `EDGE_AND_ERROR_CONTRACT` — Null, blank, malformed, and non-2xx/exception error parity.
  3. `BREAKING_API_DELTA` *(Track D)* — Explicit coverage anchored to the CVE and breaking major API change.
  4. `WIRE_CONTRACT_SEAM` *(Track E)* — Isolated boundary/wire stub proving safe library swap without MVC refactoring.
  5. `EXPLOIT_OR_REMOVAL_PROOF` — Gated offline exploit PoC (`FOSS_VERIFY_EXPLOITS`) or runtime absence proof (`FOSS_VERIFY_REMOVED`).
  6. `FRAMEWORK_BOOTSTRAP` — Full application entrypoint/context boot with zero linkage failures.

### 4.6 Independent Read-Only Adversarial Review Agent (`foss-review-summarizer`)

Full compliance reports (`HUMAN_REVIEW_REPORT.md`) are thorough (300–400 lines) for regulatory audits, which can cause reviewer fatigue. The optional **`foss-review-summarizer`** agent runs in a **fresh, read-only context window** (zero confirmation bias from the patching agent) and audits `HUMAN_REVIEW_REPORT.md` directly against `git diff` and the actual generated test files across 3 skeptical lenses (*Architecture/Diff*, *QA/Test Quality*, *AppSec/Governance*), outputting a concise **60-second Executive Review Brief** highlighting real source changes, subtle test/wire-format gaps, decisions needed now, and mandatory UAT checks.

### 4.7 Five-Layer Fail-Closed Reachability Engine (`harness/lib/native-reachability.mjs`)

False `UNREACHABLE` verdicts cause direct production exposure by suppressing real CVEs via OpenVEX or deleting live transitive libraries. The engine eliminates 7 common static-analysis traps through 5 additive layers with a **fail-closed conservative union** (any uncertainty upgrades `UNREACHABLE` -> `POTENTIALLY_REACHABLE`):

1. **Layer 1 — Non-Code Runtime Asset Scanner:** Scans Spring XML/YAML/properties, `META-INF/services/` SPI loaders, Jinja2/Thymeleaf/Freemarker HTML templates, and bundler configs (`vite.config.*`, `webpack.config.*`).
2. **Layer 2 — Cross-File Call-Graph & Re-Export Propagation:** Traverses `repo-map.json` edges to catch helper wrappers and re-exports where the vulnerable symbol is invoked outside the file that directly imports the package.
3. **Layer 3 — Universal Dynamic Loader, Deserialization & Framework Auto-Configuration Guard:** Flags `Class.forName`, `ObjectInputStream`, `importlib`, `eval`/`require(var)`, and Spring Boot / Jackson / Tomcat / Flask auto-configured libraries; also blocks Track B dead removal when the dependency graph is unresolved (`pom-static` / `requirements-static`).
4. **Layer 4 — Native Bytecode / AST Tools & External Union:** Fault-tolerantly invokes `jdeps` (Java bytecode) or `govulncheck` (Go call stacks) when available and merges external SCA reachability feeds conservatively (`REACHABLE` always wins).
5. **Layer 5 — Runtime Telemetry Empirical Verification (`--runtime-trace`):** Ingests JVM `-Xlog:class+load`, JVM agent, eBPF, or Python `sys.modules` traces. Runtime class loads override any static `UNREACHABLE` verdict to `PROVEN_REACHABLE (99%)`, while KEV/deserialization CVEs require runtime zero-load proof before Track A OpenVEX is permitted (plus optional `--prefer-minor-over-vex`).

### 4.8 Java Parent POM / BOM Cascade & Subsumption Architecture (`harness/lib/maven-bom-resolver.mjs`)

Enterprise Java repositories frequently inherit a `<parent>` POM or `<scope>import</scope>` BOM that **also appears in the CVE list** alongside 5–10 child libraries it manages. The resolver handles all 4 enterprise Maven topologies without version skew or broken builds:

| Topology | Ownership | Remediation Strategy |
| :--- | :--- | :--- |
| **External OSS Parent / BOM** | `OSS` (`spring-boot-starter-parent`, `spring-boot-dependencies`) | **Same-major:** Upgrade `<parent>` / BOM first (Pass 1), strip stale overrides (`<snakeyaml.version>` etc. `<=` new parent version), and auto-close resolved child CVEs as `SUBSUMED_BY_PARENT_UPGRADE`.<br>**Major:** Route Parent to Track D (`>= 3m` EOL), apply only compatible tactical child overrides. |
| **Internal Corporate Parent BOM** | `CORPORATE` (`com.hkbank:*`) | **Never detach** from the corporate parent (preserves Nexus mirrors, Sonar/Checkstyle plugins, and HKMA audit standards). Route to Track E Platform Engineering escalation, apply annotated temporary cohesive family overrides, and roll up across all impacted apps into **1 deduplicated `PLATFORM_PARENT_BOM_ESCALATION` ticket**. |
| **In-Repo Multi-Module Parent** | `IN_REPO` (`<relativePath>../pom.xml</relativePath>`) | Redirects via `IN_REPO_PARENT_REDIRECT` so the aggregator root `pom.xml` is patched once rather than scattering overrides into child modules. |
| **Imported BOM (`scope=import`)** | `OSS` / `CORPORATE` | Upgrades literal `<version>` or `${prop}` in `<dependencyManagement>`, cleans stale overrides, and places any cohesive family BOM override **before** existing `<scope>import</scope>` BOMs (Maven first-declaration-wins rule). |

- **Fail-Closed Parent Guard:** `<parent>` and `<scope>import</scope>` BOMs can never be classified as `UNREACHABLE` (Track A/B) and `REMOVE_DEPENDENCY` is blocked (`BLOCKED_PARENT_REMOVAL`).
- **Cohesive BOM Family Map (12 Families):** Overrides tightly coupled families atomically via Spring Boot properties (`<jackson-bom.version>`, `<netty.version>`, `<tomcat.version>`, `<spring-framework.version>`, `<spring-security.version>`, `<logback.version>`, `<log4j2.version>`, etc.) or family BOM imports to eliminate runtime `NoSuchMethodError` version skew.
- **Framework Compatibility-Boundary Gate:** Automatically blocks binary-incompatible tactical pins when the parent is locked (e.g., blocks Spring Framework 6+, Spring Security 6+, Tomcat 10+, Logback 1.4+, Hibernate 6+ inside Spring Boot `2.7.x` / Java `< 17` apps) and bundles them under the parent Track D upgrade plan.

### 4.9 Adaptive & Dynamic DAG Wave Parallelism (`harness/lib/portfolio-scheduler.mjs`)

Blindly fanning out parallel subagents across a multi-repo CSV causes race conditions whenever both an upstream Parent POM / shared library repository and its downstream consumer applications appear in the same portfolio. The scheduler replaces flat parallelism with a **3-part Adaptive Wave Engine**:

```mermaid
flowchart LR
    SCAN["Pre-Scan Manifests<br/>(pom.xml, package.json,<br/>pyproject.toml)"] --> DAG["Build Producer -> Consumer DAG<br/>+ Deterministic Cycle Guard"]
    DAG --> W0["Wave 0 (Full Parallelism)<br/>Upstream Parent BOMs +<br/>Unrelated Independent Apps"]
    W0 -->|"Synthesize Outcomes<br/>(UPGRADED->2.4.2 / BLOCKED_MAJOR)"| W1["Wave 1 (Mid-Tier / Consumers)<br/>Adopt Upstream Bump + Subsume OR<br/>Compatibility-Guarded Overrides"]
    W1 -->|"Transitive Propagation<br/>(UPGRADED->1.2.1)"| W2["Wave 2 (Grandchild Consumers)<br/>3-Tier Subsumption + Merge-Order Notes"]
```

1. **Zero-Barrier Event-Driven DAG Scheduling (`executeDagWithAdaptiveConcurrency`):** Unrelated repositories (React.js, Python Flask, standalone Java) run at full parallelism alongside upstream Parent BOMs; tasks are prioritized by **Critical-Path Length (HEFT)** and newly unblocked downstream consumers (`inDegree === 0`) are dispatched the *millisecond* their upstream Parent BOM clears—never stalling behind slow unrelated Wave 0 monoliths (`barrierStallsAvoided`). Circular dependencies are broken deterministically on the weakest edge.
2. **Cross-Wave Outcome Propagation & Speculative I/O Pre-Acquisition:** When a producer finishes, it immediately synthesizes `{ status, plannedReleaseVersion, fixedChildPackages }` for downstream consumers. While Wave 0 builds run on CPU, a background I/O worker **speculatively clones/worktrees** blocked downstream repos so they start with `0ms` checkout latency once unblocked.
3. **CPU & Memory Headroom + Heterogeneous Per-Repo RAM + Fast AIMD Concurrency Governor (`--concurrency auto`):** Samples live host CPU parallelism/load and free RAM (`computeAdaptiveConcurrencyFromHeadroom()`) to **maximize concurrency eagerly for speed**—reserving only `10%` RAM & CPU (min `512 MB`, ceiling `64`, configurable via `--reserve-ratio` / `FOSS_RESERVE_RATIO`) while sizing per-repo memory footprints (`256 MB` static triage, `768 MB` Node/Python builds, `1,536 MB` JVM/Maven builds). In **mixed polyglot portfolios**, slot ceilings size to lightweight workers (`768 MB`) while live `activeMemMb + need <= availMemMb` bin-packing enforces exact `1,536 MB` JVM budgets so non-JVM apps never stall behind a single JVM repo. Re-evaluates headroom live mid-wave (`HEADROOM_THROTTLE_DOWN` on low RAM, instant `HEADROOM_RECOVERED` restore when RAM frees up) and combines with fast AIMD recovery (`+ceil(gap/4)` per healthy completion) after transient Nexus `429`/5xx blips.
4. **Default `main` Branch Checkout & Bare Git Mirror Pool (`repo-manager.mjs`):** Uses non-blocking `acquireRepoAsync()` with copy-on-write reflinks (`COPYFILE_FICLONE`) and an optional persistent local bare mirror pool (`--mirror-dir` / `FOSS_GIT_MIRROR_DIR`) + `git worktree add` explicitly anchored to **`main`** by default (falling back cleanly if a legacy repo uses `master` or specifies a CSV `branch`).

### 4.10 Fault-Tolerant Internal Sonatype IQ-First Intel Triage & Multi-Nexus Reconciliation (`sonatype-iq-scanner.mjs`, `advisory-lookup.mjs`, `nexus-registry.mjs`, `sonatype-iq.mjs`, `intel-prefetch.mjs`)

- **Internal Sonatype IQ Server-First Triage (`queryIqComponentRemediation`):** During build-time IQ discovery and remediation triage, the harness reads embedded IQ remediation recommendations and queries your internal Sonatype IQ Component Remediation API v2 (`GET /api/v2/applications?publicId=<id>` -> `POST /api/v2/components/remediation/application/<internalId>?stageId=<stage>`) to resolve safe upgrade versions (`next-no-violations`, `next-non-failing`, `next-no-violations-with-dependencies`) **100% inside the corporate network** (`INTERNAL_SONATYPE_IQ_VERIFIED`, zero outbound internet calls).
- **Targeted External Fallback (`lookupReliableCveFixesBatch`):** Only when internal Sonatype IQ does not respond within **10 seconds** (`SONATYPE_IQ_TIMEOUT_MS=10000`, tripping the portfolio-wide origin circuit breaker) or has no remediation version for a specific CVE does the harness fall back in parallel to external reliable sources (**OSV.dev**, **NVD**, **CISA KEV**, **FIRST EPSS**).
- **Parallel Multi-Nexus Reconciliation (`queryNexusAvailableVersionsBatch`):** Supports one or **multiple internal/external Nexus & Artifactory registries** (`--nexus-urls` / `NEXUS_URLS`, comma-separated `--nexus-url`), querying all configured registries in parallel per package, merging available non-quarantined versions, and fail-safe excluding any version quarantined in *any* corporate Nexus Firewall.
- **Zero Hardcoded Internal URLs:** Sonatype IQ URLs are parsed dynamically from `Agent.md` or CSV links (preserving custom ports and reverse-proxy subpaths like `/nexus-iq`) or provided explicitly via `--iq-url` / `SONATYPE_IQ_URL`.
- **Host-to-Sandbox Pre-Fetch Bundle (`prefetch-intel` → `--intel-dir --offline`):** For strictly air-gapped sandboxes, one command outside the sandbox snapshots IQ reports, advisories, KEV, and multi-Nexus versions in parallel into a portable read-only folder consumed inside the sandbox with zero network calls.

### 4.11 SOTA Performance, Caching & Token-Efficiency Architecture (`exec-async.mjs`, `perf-cache.mjs`, `repo-map.mjs`, `mcp-server.mjs`)

To maximize multi-repo throughput and minimize LLM token spend across banking-scale portfolios (100+ repositories), the harness implements 8 industry-SOTA engineering optimizations:

1. **True Non-Blocking Async Subprocesses (`exec-async.mjs`):** All build/test commands (`mvn`, `npm`, `pytest`, generic shell adapters) and Git operations (`acquireRepoAsync`) use streaming non-blocking `spawn`/`execFile` so concurrent workers never freeze the Node.js event loop. Maven builds automatically enable `-Daether.syncContext.named.factory=file-lock` (preventing concurrent `~/.m2/repository` lock contention) and `-T 1C` on multi-module reactors.
2. **Linear $O(N)$ Structural Indexing & Single-Pass `RepoScanContext` (`repo-map.mjs`, `native-reachability.mjs`):** Replaced nested $O(N^2)$ regex graph building with an inverted identifier-token index ($O(N \cdot \bar{T})$), instant 0-change SHA-256 short-circuiting, and a lazily-memoized per-repo `RepoScanContext` so scanning $K$ CVEs reads source/asset files once instead of $K$ times.
3. **Single-Flight Coalescing, Native Batch Intel & Persistent TTL Disk Cache (`perf-cache.mjs`):** Coalesces concurrent workers requesting the same CVE, CISA KEV feed, or Nexus package into **1 in-flight Promise** (zero thundering herd); uses **FIRST EPSS batch queries** (up to 100 CVEs in 1 HTTP call) and **OSV `POST /v1/querybatch`**; overlaps Phase 0.25 portfolio prefetch with repo acquisition; and persists 24h advisory / 6h Nexus TTL caches (`--disk-cache-dir` / `FOSS_DISK_CACHE_DIR`).
4. **Content-Addressable Storage (CAS) Unchanged-App Skipping (`--cas-cache`):** Hashes `(commitSha/manifestHash, sortedCVEs, policy, nexusSignature)` per application so recurring nightly/weekly portfolio runs skip unchanged repos in `< 5ms` (36x+ faster on warm runs).
5. **Deterministic-First Hybrid Escalation (0 LLM Tokens for Tracks A/B/C):** The deterministic Node engine resolves 100% of Track A (OpenVEX), Track B (dead removal), and clean Track C (minor/patch upgrades) at **0 LLM tokens**; LLM coding subagents wake only for failing builds, Track D bespoke call-site migrations, or Track D/E semantic test refinement.
6. **Shared-CVE Migration Playbook Memoization & Zero-Token AST Codemods (`<outDir>/playbooks/`):** Persists verified `(ecosystem, package, fromMajor->toMajor)` migration recipes, mock-isolated test templates, and deterministic AST codemod hints (`OpenRewrite`, `jscodeshift`, `LibCST`) so App #2..#N reuse a compact ~250-token recipe instead of re-exploring from scratch.
7. **Minified MCP/Plugin Payloads, Pointer-over-Payload & Role-Scoped Tool Schemas:** `mcp-server.mjs` and `foss-guardrail.ts` emit minified JSON (saving 25–35% whitespace tokens per call; opt-in `FOSS_PRETTY_JSON=1`), `foss_state status` defaults to a compact pointer view (`compact: true`), and `FOSS_MCP_ROLE` (`triage` | `remediator` | `test-architect` | `verifier` | `reviewer`) filters tool schemas per subagent role.
8. **Enclosing-Block Slicing, KV-Cache Prefix Discipline & Selective Adversarial Review:** `queryDependencySlice()` expands matches to complete enclosing functions/methods (brace/indent-aware) to eliminate follow-up `read_file` turns; agent prompts keep static rules byte-identical at the top for 80–90% provider KV cache hits; and `foss-review-summarizer` automatically skips trivial Quick-Win PRs (`blastScore <= 4`).
9. **Real-Time Parallel Progress & Liveness Heartbeat (`progress-logger.mjs`):** Streams timestamped worker start/stage (`BASELINE_BUILD`, `INTEL_TRIAGE`, `POST_REMEDIATION_BUILD`, `BUILD_RESULT`), `DAG_UNBLOCK`, `CONCURRENCY_CHANGE`, `CAS_HIT`, and periodic **`[ALIVE]`** heartbeats (default 5s, `--heartbeat-ms`, `--quiet`) to `stderr` (keeping `stdout` pure JSON) and persists the full transcript to `<outDir>/portfolio-run.log`.

### 4.12 Org-Wide Daily Sonatype IQ Discovery, Structured Ledger & Cross-Agent Query Architecture (v3)

Full specification: [`docs/superpowers/specs/2026-12-16-org-daily-iq-ledger-design.md`](superpowers/specs/2026-12-16-org-daily-iq-ledger-design.md).

1. **Minimal Org Input (`git_repo_url`, `application_id`):** Daily runs ingest only `(git_repo_url, application_id)` (plus optional `branch`, `subpath` for monorepos, `org_unit`, `owner_team`)—never requiring pre-exported CVE lists. Primary identity is `application_id` so multi-app monorepos never collide.
2. **Sonatype IQ Server URL from `Agent.md`:** Parsed from repo/org `Agent.md` / `AGENTS.md` (precedence: `--iq-url` > `SONATYPE_IQ_URL` > repo `Agent.md` > org/global `Agent.md`), while credentials remain strictly in environment variables or Vault (`GR-004`).
3. **Polyglot Build-Time Sonatype IQ Evaluation:** Executed inside each language's real native build so transitive dependencies and BOMs are resolved accurately:
   - **Java Maven:** `clm-maven-plugin:evaluate` (`-Dclm.applicationId=<id> -Dclm.serverUrl=<url> -Dclm.stage=build -Dclm.resultFile=.foss-remediator/iq-eval-result.json`) or `nexus-iq-cli` on `target/`.
   - **Java Gradle / Node-React / Python / Go / Rust / .NET / Ruby / PHP:** Native build + `nexus-iq-cli` against resolved lockfiles/artifacts (`build/libs`, `package-lock.json`/`pnpm-lock.yaml`, `.venv`/`requirements.txt`, `go.sum`, `Cargo.lock`, `project.assets.json`), with declarative **CycloneDX SBOM -> IQ REST API** fallback and 10s circuit-breaker failover to OSV.dev (tagged `discoverySource: FALLBACK_OSV_DEGRADED`).
   - Distinguishes IQ policy-fail non-zero exit codes (scan succeeded, CVEs discovered) from network/auth failures.
4. **Structured Queryable Storage, Configurable Mounted SQLite Path & Daily Snapshots:**
   - **Configurable SQLite WAL Ledger (`resolveLedgerPaths`):** Supports mounting an external persistent volume in sandboxed OpenCode / Docker / CI runners with strict precedence: `--db-path` > `CYBER_LEDGER_DB_PATH` / `FOSS_LEDGER_DB_PATH` > `<dataDir>/foss-ledger.sqlite` (and `--data-dir` > `CYBER_DATA_DIR` / `FOSS_DATA_DIR` > parent of `dbPath` > `.foss-remediator/cyber-ledger`). Passing a mounted directory path to `--db-path` automatically appends `foss-ledger.sqlite`. Normalized tables (`runs`, `applications`, `app_snapshots`, `findings`, `daily_diffs`) use idempotent `UPSERT` per `(snapshot_date, task_type, application_id)` and WAL concurrent-reader mode (plus 1:1 PostgreSQL scale-out path).
   - **Immutable Daily Snapshots (`snapshots/YYYY-MM-DD/`):** `snapshot.json`, streamable `findings.ndjson` (DuckDB/Splunk/BI-ready), `daily-diff.json`, `DAILY_DIFF_SUMMARY.md`, and `manifest.sha256`, promoted atomically to `latest/` (`latest/snapshot.json`, `latest/daily-diff.json`, `latest/apps/<application_id>.json`).
   - **Daily Diff Engine:** Classifies every change vs. Day $T-1$ into `NEW_DISCLOSURE` (same commit SHA, new CVE), `NEW_DEPENDENCY_COMMIT` (commit SHA changed), `RESOLVED`, `PERSISTENT_OPEN` (with `age_days`), `SEVERITY_OR_KEV_ESCALATED`, and `BUILD_REGRESSED`.
   - **Cross-Agent / External App Access:** Read-only `foss_query` MCP tools (`FOSS_MCP_ROLE=reader`, supporting `dbPath` & `dataDir`: `app-breakdown`, `latest-by-app`, `daily-diff`, `trend`, `search-cve`, `repo-bundles`), `cli.mjs query --db-path`, native SQLite views (`v_latest_app_vulnerability_breakdown`, `v_app_vulnerability_breakdown`, `v_latest_app_findings`), versioned JSON schemas, and read-only SQLite WAL access.

### 4.13 Known Concurrency Blockers & Org-Scale Hardening Roadmap

Engineering audit of the current runtime (`c6372b8`) identified the following concurrency blockers and org-scale weaknesses to harden alongside v3 implementation (full file/line matrix in [`2026-12-16-org-daily-iq-ledger-design.md`](superpowers/specs/2026-12-16-org-daily-iq-ledger-design.md#6-deep-engineering-audit-current-design-weaknesses--concurrency-blockers)):

- **Remaining `spawnSync`/`execFileSync` Event-Loop Blockers:** `native-reachability.mjs` Layer 4 (`tryGoVulnCheck`, `tryJavaJdeps`), `blast-radius.mjs`, and `env-preflight.mjs` still run synchronous subprocesses; convert to `spawnAsync`/`execFileAsync`.
- **Global Worker Stall on `await portfolioPrefetchPromise`:** Remove global upfront await in `portfolio-orchestrator.mjs`; use streaming per-CVE `withSingleFlight()` coalescing as IQ scans report CVEs.
- **Sonatype IQ Server Concurrency & Per-`application_id` Lock:** Dedicated `--iq-concurrency` semaphore (eager default `12`, decoupled from CPU/build workers), per-`application_id` mutex, and `429`/`503` jitter backoff.
- **Bare Git Mirror Worktree Lock Collisions & Non-Atomic Cache Writes:** Serialize `git fetch`/`git worktree add` per bare mirror via async mutex; switch `perf-cache.mjs` (`playbooks/`, `cas-cache/`, TTL disk cache) to atomic unique-temp + rename writes.
- **Remote-Only DAG Blindness:** Pre-scan manifests directly from bare mirrors via `git show main:pom.xml` (zero working-tree checkout) so org-wide remote Git URLs build accurate Parent-BOM DAGs.
- **Daily CAS Invalidation, Orphan Process-Tree Leaks & Disk/RAM Scale:** Never skip daily IQ discovery on a new calendar day (key remediation CAS on `(commit_sha, iq_findings_hash)`); enforce per-app wall-clock timeout with full process-tree kill (`taskkill /T /F` on Windows, `-pid` group kill on POSIX); stream results to SQLite/NDJSON and immediately prune temp worktrees after artifact extraction; support horizontal sharding (`--shard i/N`) for 500+ repo organizations.

### 4.14 v4 Proprietary Core Intelligence: Operational Cyber Ontology, Delta-Edge Graph, Built-in FTS5 & Scoped Confluence MCP Bootstrap (`harness/core/intelligence/`)

Full specification: [`docs/superpowers/specs/2026-12-16-global-v4-ontology-graph-design.md`](superpowers/specs/2026-12-16-global-v4-ontology-graph-design.md).

> **Strict Proprietary Core vs. Thin External Skill IP Boundary:** The entire Graph + Operational Cyber Ontology engine (`harness/core/intelligence/{index,cyber-ontology,graph-advisor,ontology-bootstrap}.mjs` and `harness/core/intelligence/data/{ontology-core,regulatory-packs}.json`) belongs **exclusively to the private Cyber Core Harness (`@hkbank/cyber-core-harness`, `private: true`, `UNLICENSED`)** and is strictly separated from the shareable thin pure-Markdown skill layer (`packages/foss-remediator-skill/`, `packages/skills/*`). On every `npm run build:packages`, `scripts/ip-boundary-check.mjs` hard-fails the build if any executable code, data file, or proprietary graph/ontology command/table/schema leaks into an external thin skill. At runtime, setting `CYBER_CORE_EXPOSURE=thin-skill` (or `FOSS_MCP_ROLE=thin-reader`) hides and blocks all proprietary graph/ontology MCP actions while still letting the Core execute its graph/ontology intelligence opaquely server-side during scans.

1. **Lightweight 10-Class Certified Operational Ontology (`harness/core/intelligence/data/ontology-core.json` + O(1) Class Closure):** Unifies multi-skill outputs (`foss-remediation`, `secret-hygiene`, future `sast`/`iac`) into canonical typed classes (`OrgUnit`, `Asset`/`CriticalOperationAsset`, `Component`/`CorpParentBOM`/`OSSParentBOM`, `Finding`, `Weakness`, `Countermeasure`/`ApprovedReplacementLibrary`, `Evidence`, `RegulatoryControl`, `WorkItem`, `CodeChange`) with precomputed O(1) `ontology_class_closure` inheritance and Closed-World SHACL-lite constraints (`ONT-C01`..`ONT-C06`).
2. **HK-First Flagship Pack + Zero-Code Global Expansion (`harness/core/intelligence/data/regulatory-packs.json`):** Activates `GLOBAL-CORE` (`NIST SSDF`, `OWASP ASVS/A03`, `ISO 27001`, `MITRE D3FEND 1.0`) + deep flagship **`HK-HKMA`** (`TM-G-1`, `TM-C-1 / C-RAF 2.0`, `OR-2` Tier-1 Critical Operations, `SA-2`, `HK PDPO`) by default, with global expansion packs (`PCI-DSS-4`, `EU-DORA`, `UK-PRA-FCA`, `US-FFIEC-NYDFS-SOX`, `SG-MAS-TRM`, `AU-APRA-CPS234`, `CH-FINMA`) enabled per app/region via CSV or `Agent.md`.
3. **Co-Located Mounted Persistence (`<dirname(dbPath)>/ontology/`):** Persists `ontology-certified.json`, `ontology-bootstrap-draft.json`, `ONTOLOGY_BOOTSTRAP_REVIEW.md`, `drift-status.json`, and immutable `history/` right alongside the mounted SQLite DB file (`--ontology-dir` / `CYBER_ONTOLOGY_DIR` override) and auto-hydrates automatically on every `openCyberLedger()` startup.
4. **Automated Narrow-Scope Confluence MCP Bootstrapper (`harness/core/intelligence/ontology-bootstrap.mjs` — step-by-step guide: [`docs/ONTOLOGY_CONFLUENCE_BOOTSTRAP.md`](ONTOLOGY_CONFLUENCE_BOOTSTRAP.md)):** Connects to your internal Confluence MCP stdio server (or REST / offline map) with a **hard FOSS/Cyber/SDLC scope firewall** (blocking HR, Payroll, M&A, Finance, and Customer PII pages), strips indirect prompt-injection lines, parses HTML/Markdown tables deterministically (`0` LLM tokens), enforces **verbatim `exactQuote` provenance verification** on any LLM prose candidates, and detects policy updates via lightweight Confluence `pageVersion` drift checks.
5. **Delta-Edge Knowledge Graph + Built-in SQLite FTS5 (`graph_edges_current`, `graph_edge_history`, `entity_aliases`, `knowledge_docs_fts`):** Keeps live topology hot (`< 15ms` multi-hop CTEs via 4 covering indexes) while logging only daily edge deltas, and powers 10 internal read-only `foss_query` actions (`ontology-schema`, `ontology-validate`, `bom-leverage`, `blast-graph`, `toxic-combos`, `regulatory-posture`, `search-knowledge`, `canary-plan`, `endpoint-exposure`, `simulate-upgrade`).
6. **Closed-Loop Graph-Driven Remediation (`harness/core/intelligence/graph-advisor.mjs`):** Feeds the SQLite Knowledge Graph actively back into `runDailyCyberOrgScan` and `defaultAppWorker` across all 8 opportunities: (1) supplying Confluence `REPLACES` SOP guidance hints to Track E Option 1 **strictly verified live against Internal Nexus as Golden Source of Truth** (auto-rejecting stale/quarantined Confluence hints and resolving the golden Nexus version), (2) short-circuiting active unexpired `WAIVED_BY` waivers (auto-reopening on expiry `ONT-C06`) and `OPEN` PRs (`ADDRESSED_BY`) while attaching inherited `CorpParentBOM` Platform Jira keys, (3) enforcing O(1) `ontology_class_closure` (`HighRiskRuntimeWeakness` -> blocking static-only OpenVEX) + MITRE D3FEND countermeasures, (4) seeding remote Parent-BOM DAG edges & Tier-1/Toxic-Combo priority before cloning, (5) recalling verified playbooks & build-repair hints via FTS5 and writing green-build `VerifiedPlaybook` learnings back to SQLite, (6) **Canary-First Cohort Rollout (`canary-plan`)**, (7) **Persisted Endpoint Exposure Subgraph (`endpoint-exposure`, `<= 50` edges/app)**, and (8) **Pre-Change What-If Upgrade Simulation (`simulate-upgrade`)**.

### 4.15 v4.1 Execution Resilience & 5-Lane Multi-Phase Pipelined Parallelism (`resilience.mjs`, `portfolio-scheduler.mjs`, `portfolio-orchestrator.mjs`, `cyber-core.mjs`)

To handle intermittent corporate timeouts, `502`/`503`/`504` service blips, and `429` rate limits **and** maximize CPU/I/O parallelism across every phase including **post-remediation scanning**:

1. **Unified Zero-Dependency Resilience Engine (`harness/lib/resilience.mjs`):**
   - **3-State Origin Circuit Breaker (`OriginCircuitBreaker`: `CLOSED -> OPEN -> HALF_OPEN`):** Hard unreachable errors (`ENOTFOUND`, `ECONNREFUSED`) trip immediately on failure #1 (`0ms` fast-fail in air-gapped sandboxes), whereas transient `429`/`502`/`503`/`504`/timeout blips open only after 3 consecutive failures and automatically probe `HALF_OPEN` after exponential cooldown (`30s -> 60s -> 120s`) to restore full internal Sonatype IQ / Nexus service mid-run!
   - **Error-Classified Full-Jitter Backoff + `Retry-After` (`fetchWithResilience`):** Automatically retries `408`/`429`/`500`/`502`/`503`/`504` and transient `ECONNRESET`/`ETIMEDOUT`/`EPIPE`/`EAI_AGAIN` within strict wall-clock budget while failing fast (`0` retries) on `400`/`401`/`403` (auth / Nexus Firewall Quarantine) and `404`, with per-origin `429`/`503` pause coordination across concurrent workers.
   - **Transient-Only Subprocess Retry (`spawnAsyncWithRetry` + `AbortSignal`):** Retries transient Git / Nexus / IQ CLI network resets (`502`/`503`/`504`/`Connection reset`), never retrying deterministic compile, unit test, or `403` quarantine failures, and terminates full child process trees cleanly on Windows & POSIX when aborted.
   - **Per-App Watchdog, Deferred Tail Re-Queue, Fixed AIMD & Crash-Safe `--resume`:** Enforces `--app-timeout-ms` (default `600000` / 10m), auto-requeues transient `INFRA_PRESSURE` timeouts/outages inside the same run (`--max-app-retries 2`), prevents deterministic `BUILD_FAILED` or single-package `403` quarantine errors from collapsing org-wide AIMD concurrency, and skips already-persisted SQLite WAL snapshots in `< 5ms` via `daily-run --resume`.
2. **5-Lane Out-of-Order Pipelined DAG Scheduler + Intra-App Overlap:**
   - **Lane 1 (`IO_ACQUIRE`):** Speculatively prefetches Git mirrors / worktrees (up to `min(32, max(12, maxConcurrency * 2))` eager concurrent clones) for **both** lookahead Wave 0 queued repos AND blocked downstream consumers (`0ms` checkout handoff); Phase 0.25 overlaps `16`-way Advisory + Multi-Nexus prefetch with Lane 1 clones.
   - **Lane 2 (`INTEL_DISCOVERY`) + Intra-App Stage A (`Promise.all`):** Overlaps baseline native builds (`15–45s`) concurrently with `12`-way Sonatype IQ / Confluence fetches and `16`-way Advisory / Multi-Nexus network triage, followed by **`16`-way parallel per-CVE reachability (`Stage B`)** and a single batched post-patch `inventory()` (zero repeated `inventory()` calls inside quick-win loops).
   - **Lane 3 (`CPU_BUILD_PATCH`):** Runs minimal manifest patches and post-remediation native builds under eager **90% live CPU/RAM headroom (10% default reserve, min `512 MB`, ceiling `64`, mixed-polyglot heterogeneous RAM bin-packing, instant `HEADROOM_RECOVERED` restore, and fast `+ceil(gap/4)` AIMD recovery on healthy completions; configurable via `--reserve-ratio` / `FOSS_RESERVE_RATIO`)**, then **immediately releases the heavy `1,536 MB` build slot** and unblocks downstream DAG consumers before report generation!
   - **Lane 4 (`POST_REMEDIATION_SCAN`, `--post-scan-concurrency`, `--post-scan-iq`):** Runs concurrently (up to `min(32, max(12, maxConcurrency * 2))` eager post-scan slots, `16`-way per-CVE scrutiny/reachability, `12`-way IQ semaphore) with the next queued app's Lane 3 CPU build—executing batched post-patch rescans, optional live **Post-Remediation Sonatype IQ Re-Evaluations**, parallel Track D/E deep dives & test scaffolds, closed-loop SQLite graph learning, and Markdown reports.
   - **Lane 5 (`PERSIST_AND_CLEANUP`):** Exports self-contained **per-Git-repo persistent evidence package bundles** (`repo-evidence-packager.mjs`: `<evidenceRoot>/<repoSlug>/` containing `HUMAN_REVIEW_REPORT.md`, `REPO_REVIEW_REPORT.md`, `repo-evidence-package.json`, `manifest.sha256`, `build-logs/`, `audit-log.jsonl`, and all per-CVE `DEEP_DIVE.md`/proposals/OpenVEX/tests, monorepo-merged under per-repo mutex **before** pruning!), persists **100% structured scan report data & Sonatype IQ report URLs** (`applications.latest_iq_report_url`, `app_snapshots.iq_report_url` / `post_iq_report_url`, `findings.iq_report_url`) into SQLite WAL (`app_snapshots`, `findings`, `repo_evidence_bundles`, plus built-in SQL views `v_latest_app_vulnerability_breakdown` & `v_latest_app_findings`, queryable via `foss_query app-breakdown` & `repo-bundles`), and offloads workspace pruning to a non-blocking async background pool (`concurrency: 8`, cleanly drained before exit).
3. **Zero-Polling Push Notifications, Atomic Completion Sentinels & Junior-Friendly Plain-English Reports (`notifier.mjs`, `architectural-narrative.mjs`, `evidence-bundler.mjs`):**
   - **Zero-Polling Lifecycle Pushes (`--notify-webhook` / `FOSS_NOTIFY_WEBHOOK_URL`):** Auto-detects Slack, Microsoft Teams, Feishu/Lark, or generic JSON payloads and pushes only on `RUN_START`, `25%`/`50%`/`75%`, `APP_FAILED`, and `RUN_COMPLETE`, while atomically maintaining `run-status.json`, `events.ndjson`, and `RUN_COMPLETE.json` completion sentinels so neither operators nor AI orchestrators ever need to poll in a loop.
   - **Junior-Friendly Plain-English Walkthroughs & Glossary:** Every `HUMAN_REVIEW_REPORT.md` opens with a 3-step plain-English developer action plan and closes with a 1-table developer glossary; every `DEEP_DIVE.md` opens with a structured 5-question walkthrough (*What is wrong?*, *Does it affect our code?*, *What did the tool do?*, *Could this break our app?*, *Your exact 1-2-3 next steps*) persisted both in Markdown and structured JSON (`bundle.json` + SQLite `findings.detail_json`).
4. **Failure-Pattern Dynamic Retry Strategist, Embedded SQLite Durable Workflows, Dead Letter Queue & OpenCode v1.19.x Automatic Wake-Up (`resilience.mjs`, `durable-workflow.mjs`, `opencode-v1-wakeup.mjs`):**
   - **7-Pattern Adaptive Retry Engine (`AdaptiveRetryStrategist` + Sliding-Window `RetryBudget`):** Dynamically adjusts retries, decorrelated jitter, concurrency actions, and timeouts per failure class—`LOCK_CONTENTION` (`120–600ms` ultra-short jitter, `KEEP` concurrency), `TRANSIENT_SOCKET_RESET` (`250ms–2.5s`, `KEEP`), `RATE_LIMITED_429` (`Retry-After`, `TRIM`), `UPSTREAM_5XX_BURST` (burst-scaled jitter, `TRIM`), `RESOURCE_PRESSURE_OOM` (`HALVE` concurrency + low-concurrency isolation slot), `APP_TIMEOUT_HANG` (`1.5x` extended deadline), and `POISON_PILL_DETERMINISTIC` (`0` retries -> immediate DLQ + agent wake-up!).
   - **Embedded DBOS/Restate-Style SQLite Durable Workflows & Dead Letter Queue (`durable-workflow.mjs`):** Persists idempotent step checkpoints (`durable_workflows`, `durable_steps`) with crash-recoverable leases so completed steps replay in `< 2ms` without re-compiling, and quarantines exhausted/poison-pill repos into `dead_letter_queue` with selective replay (`cli.mjs dlq list|inspect|stats|redrive|resolve|dismiss` and MCP `foss_query dlq-list|dlq-stats|workflow-status`).
   - **OpenCode v1.19.x Automatic Wake-Up (`opencode-v1-wakeup.mjs` + `@hkbank/opencode-v1-foss-guardrail`):** Tracks live `IDLE`/`BUSY` session state via `@opencode-ai/plugin` `event` hooks, buffers wake events while `BUSY`, flushes a single coalesced prioritized prompt on `session.idle`, watches `wake-doorbell.json` via `fs.watch` for `< 50ms` instant wake when already `IDLE`, cascades through `client.session.promptAsync` -> `client.session.prompt` -> HTTP `POST /session/:id/prompt_async` (`cli.mjs wakeup watch|push`), and enforces at-most-once `wake-cursor.json` ack + anti-loop rate caps.

### 4.16 v4.2 Computation-First, Inference-on-Top Hybrid Architecture & Intelligent Build-Failure Recovery (`build-failure-recovery.mjs`, `codemod-executor.mjs`, `test-generator.mjs`, `nexus-registry.mjs`)

Aligned with Thoughtworks's **Computational vs. Inferential Harness Engineering** model (*"Computation First, Inference on Top"* — 2×2 Guides × Sensors):

1. **0-Token Single-Repo Computational Pipeline (`foss_sca single-run` / `cli.mjs single-run`):** Interactive `/foss-run` executes Phase 0 SDLC context, Phase 1 repo-map/reachability/IQ-first + Nexus minor-ladder triage, Track A/B/C Quick Wins, native build + best-effort build recovery, and HKMA evidence bundling in **one 0-token deterministic pass**, waking inferential subagents (`@foss-test-architect`, `@foss-remediator`, `@foss-review-summarizer`) **only** for returned `escalations[]` (Track D/E or unresolved builds).
2. **Range-Aware Nexus Minor-Version Candidate Ladder (`nexus-registry.mjs`):** Expands internal Nexus reconciliation beyond exact advisory strings to include **all non-quarantined, EOL-safe (`>= 3m`), non-prerelease same-major releases `>= minFixFloor`** (newest-first `sameMajorCandidateLadder` + `buildNexusMinorCandidateLadder` for companion/transitive libraries), rescuing fixes even when an advisory's minimum floor version was pruned or quarantined in Nexus.
3. **4-Stage Best-Effort Build-Failure Recovery & Self-Hardening FTS5 Flywheel (`build-failure-recovery.mjs`):**
   - **Stage 0A (`0` tokens):** Replays verified SQLite FTS5 `BUILD_ERROR_SIG` recovery recipes (`recordBuildErrorRecoveryRecipe` / `lookupBuildRepairHint`) when sibling repos already solved the same error signature.
   - **Stage 0B (`0` tokens):** Steps across verified same-major Nexus ladder candidates (`>= minFixFloor`, e.g., latest minor or compatible step-down) inside a manifest snapshot sandbox.
   - **Stage 0C (`0` tokens — Poison-Pill Bisection):** On multi-CVE failures, isolates the single breaking CVE so all clean Quick Wins still ship green (`BUILD_PASSED_PARTIAL_QUICK_WINS`) instead of discarding the whole PR.
   - **Stage 1–3 (Bounded Inferential Build-Failure Reasoner, `<= 3` hypotheses):** Assembles a bounded `<= 2,500`-token **`BUILD_FAILURE_PACKET.json`** (ACI error digest, implicated direct/companion/transitive packages, **closed verified Nexus candidate menu**, and enclosing-block repo-map slices; also embedded directly into OpenCode v1.19.x automatic wake-up prompts for Turn-1 action!). Every LLM hypothesis is validated deterministically by `validateRecoveryHypothesis()` (blocking hallucinated versions, quarantined artifacts, silent major jumps `GR-007`, imminent-EOL `GR-009`, floor regressions, and test/secret tampering) before execution; verified fixes promote into SQLite FTS5 so future repos solve the same failure at **0 LLM tokens**.
4. **Tier-0.5 Deterministic AST Codemod Executor (`codemod-executor.mjs` / `cli.mjs codemod`):** Applies built-in zero-dependency mechanical Track D transforms (SnakeYAML 1.x→2.x `LoaderOptions`, `javax.* -> jakarta.*`, Werkzeug `url_quote` compat) inside a `GR-005` blast-bounded rollback sandbox + real build oracle before waking `@foss-remediator`, promoting verified migrations into shared playbooks.
5. **Dynamic `test-spec.json` + Context-Backed Agentic Test Synthesis & `GR-010` Sensor (`test-generator.mjs`, `tool-dispatcher.mjs`):** Extracts exact discovered routes, call-site signatures, **1 real existing repo test exemplar** (auto-matching framework & mock conventions across any language with zero per-language boilerplate), CVE/CWE/ontology mechanics, Layer 3.5 confirmed attack paths, and `forbiddenMockPrefixes` into bounded **`test-synthesis-context.json`** (`<= 3,000` tokens). Selective trigger skips Track A/B & covered Track C at `0` tokens and fires `runAgenticTestSynthesis()` ONLY on Track D, Track E, and uncovered high-risk Track C through 4 deterministic gates: Test-Directory-Only Write Fence (`GR-001`), **`GR-010` Anti-Tautology & Mock-Isolation Audit** (`seal-baseline` + `cli.mjs test-audit`), Boundary/Symbol Reach Check, and real baseline execution with `<= 3` ACI self-repair turns before SHA-256 baseline sealing (`GR-002`).
6. **Layer 3.5 Evidence-Cited Semantic Reachability & Exploitability Triage (`semantic-reachability.mjs` / `cli.mjs reachability-packet`):** Fires selectively on ambiguous fail-closed `POTENTIALLY_REACHABLE` Track D/E & HIGH/CRITICAL findings, feeds bounded `REACHABILITY_TRIAGE_PACKET.json` (`Controller -> Service -> Sink`), verifies every cited `{ file, exactQuote }` **verbatim against repository files** (`verifyExactCodeQuoteInRepo`), enforces the **Hard Banking Invariant (`autoClosePermitted: false` — never silently auto-closing OpenVEX without AppSec sign-off)**, and pipes `CONFIRMED_EXPLOITABLE` attack paths straight into `test-synthesis-context.json`.
7. **Repo-Specific Track E Replacement Blueprints & Internal Nexus Golden Source (`impact-analyzer.mjs`, `nexus-registry.mjs` / `cli.mjs track-e-blueprint`):** Treats **Internal Nexus as the authoritative Golden Source of Truth** for `ApprovedReplacementLibrary` availability, version, and non-quarantine status—using Confluence strictly for **SOPs, SLAs, CAB governance, and candidate guidance hints** (`resolveGoldenApprovedReplacement` rejects stale/quarantined Confluence hints and flags `STALE CONFLUENCE GUIDANCE REJECTED BY NEXUS`). Packages call-site slices, detected runtime protocol features (`timeouts`, `tls-ssl`, `redirects`, `auth-headers`, `proxy-egress`, `connection-pooling`, `retries`, `encoding-charset`), and Nexus-verified golden replacements into `TRACK_E_BLUEPRINT_PACKET.json`; deterministically blocks blueprints proposing quarantined/missing libraries, checks verbatim `beforeExactQuote` snippets, `GR-009` EOL safety, behavioral gotchas, and effort sizing (`TRACK_E_MIGRATION_BLUEPRINT.md`), while remaining strictly paused under `GR-008`.
8. **Semantic Golden-Master Diff Triage (`golden-master.mjs` / `foss_golden_master triage-diff` / `cli.mjs golden-diff-triage`):** Fires **only** when `diffGoldenMaster()` returns `matched: false` (`0` tokens on exact match). Runs a deterministic safety fence first (`classifyDeterministicHardBlockDiff`) that **immediately fast-fails at `0` tokens** (and deterministically overrides any adversarial LLM!) on numeric/financial precision drift (`"100.50"` -> `100.5`), HTTP status regressions, or schema field removals; for remaining ambiguous string diffs, separates benign parser wording / intentional security hardening (`BENIGN_COSMETIC_OR_WORDING`, `INTENTIONAL_SECURITY_HARDENING`) from breaking regressions (`GOLDEN_DIFF_TRIAGE.md` with mandatory human sign-off checkbox).
9. **Minimal, Drift-Free Inferential Guides:** `.opencode/agents/foss-orchestrator.md` stays concise (`<= 45` lines) and synced with internal Sonatype IQ-first behavior so agent prompts never duplicate or contradict harness code; `ROLE_TOOL_ALLOWLIST.triage` exposes `foss_impact`.

### 4.17 2-Tier Hybrid Scheduler Watchdog & Live Runtime Control Plane (`harness/lib/scheduler-watchdog.mjs`, `portfolio-scheduler.mjs`, `portfolio-orchestrator.mjs`, `cyber-core.mjs`)

To adapt concurrency, retry policies, and execution plans mid-run based on live runtime context—minimizing human intervention without wasting LLM tokens on continuously-polling agent loops—the DAG scheduler embeds a **2-Tier Hybrid Watchdog** operating through a typed, safety-clamped **`SchedulerControlPlane`**:

1. **Tier 1 — Deterministic Local Watchdog Daemon (`0` LLM tokens, `< 5ms` per tick, enabled by default):**
   - **AIMD Sawtooth Oscillation Damping:** Detects rapid throttle-down / ramp-up reversals and holds `globalCeiling` at the last stable green concurrency instead of oscillating.
   - **Correlated Fleet-Wide Infrastructure Storm Protection:** Detects when `>= 3` distinct apps hit `503` / `429` / socket-reset errors inside a sliding window and pauses new launches (`PAUSE_AND_PROBE`) with automatic health-probe resume so transient Nexus/IQ outages never burn `RetryBudget` or flood the DLQ.
   - **Correlated `401` / SSO Token Expiry Single-Alert:** Detects fleet-wide auth failures across distinct repos, pauses remaining launches, and emits **1 crisp alert** (`ESCALATE_SINGLE_HUMAN_ALERT`) instead of flooding 200 duplicate DLQ entries.
   - **Disk-Space Emergency Drain (`--watchdog-disk-min-mb`, default `2048 MB`):** Disables speculative prefetch clones (`TOGGLE_SPECULATIVE_PREFETCH`), flushes background workspace cleanup immediately, clamps concurrency to `1`, and automatically restores prior headroom once free disk recovers to `1.25×` threshold.
   - **Memory-Starvation Queue Unstick Kick:** Refreshes headroom and kicks the launch loop whenever ready apps sit idle while active slots are `0` and launches are not paused.
2. **Tier 2 — Event-Triggered Inferential Supervisor (`0` tokens on healthy runs; bounded cooldown & call cap):**
   - Wakes **only** on unresolved systemic anomalies (`CRITICAL_DAG_BOTTLENECK` blocking downstream Parent BOM consumers, `CORRELATED_FAILURE_STORM_PERSISTING`, `GLOBAL_STALL_DETECTED`, or `PERSISTENT_DEGRADATION`) with a compact `<= 1,500`-token anomaly packet (or emits a headless `WATCHDOG_INTERVENTION_NEEDED` wake-up prompt on the OpenCode v1.19.x doorbell bus).
   - **Typed Directives Only:** `SET_CONCURRENCY_CAP` (global & per-ecosystem caps, e.g., cap `java-maven: 2` while keeping `python-pip: 4`), `UPDATE_RETRY_POLICY` (`CONSERVATIVE` / `BALANCED` / `FAST_FAIL` + bounded `timeoutMultiplier`), `REORDER_EXECUTION_PLAN` (`CRITICAL_PATH_HEFT`, `FAST_NON_JVM_FIRST`, `DEFER_ECOSYSTEM`), `UNBLOCK_STALLED_DAG_NODE` (tactical upstream release so downstream consumers do not starve behind a wedged Parent BOM), `PAUSE_AND_PROBE`, `RESUME_LAUNCHES`, `TOGGLE_SPECULATIVE_PREFETCH`, and `ESCALATE_SINGLE_HUMAN_ALERT`.
   - **Deterministic Policy Safety Fence (`validateControlPlanePatch`) & Closed-Loop Auto-Revert:** Hard-blocks any patch attempting to disable `GR-001`–`GR-010`, `STOP-003` (`verifyBuild`), or tests (`skipTests`), strictly clamps numeric ranges to `[1, headroomMax]` / `[1.0, 3.0]`, and **automatically reverts** any Tier-2 override if throughput shows `0` completions and new failures or continued stall over the verification window (`TIER2_PATCH_AUTO_REVERTED`).
   - **CLI Controls:** Enabled automatically on `daily-run` and `portfolio-run`; tuneable via `--no-watchdog`, `--watchdog-interval-ms`, and `--watchdog-disk-min-mb`.

### 4.18 v5.0 SQLite Method/Parameter Code Graph, Structured Analysis Views, 12 Testing Principles, Dynamic OODA Workflow & `@foss-remediation-architect` (`code-graph-sqlite.mjs`, `analysis-store.mjs`, `test-principles.mjs`, `dynamic-remediation-loop.mjs`)

1. **Per-Repo SQLite Code Knowledge Graph (`.foss-remediator/code-graph.sqlite` — `harness/lib/code-graph-sqlite.mjs`):**
   - Replaces file-level token matching and naive header truncation (`raw.slice(0, 1200)`) with an incremental SHA-256 WAL + FTS5 SQLite code graph (`code_files`, `code_symbols`, `symbol_params`, `file_imports`, `di_collaborators`, `dto_fields`, `library_call_sites`, `code_edges`, `code_graph_fts`) powered by a zero-dependency structural AST/balanced-delimiter extractor across Java/Kotlin, JS/TS, Python, Go, C#, Rust, Ruby, and PHP (plus optional Tree-sitter `parserHook`).
   - Captures every third-party invocation down to exact `library_class`, `library_method` (including `<init>`), parsed argument expressions + parameter flow tracing, sorted `option_keys` + fingerprint hash, return bindings, caught exceptions, surrounding branch guards, DTO schemas, and injected DI collaborators safe to mock.
   - `queryMethodParamContext()` executes a sub-5ms recursive SQLite CTE (`Endpoint -> Controller.method(params) -> Service.method(params) -> LibraryClass.libraryMethod(args)`), exposed via `cli.mjs code-graph` and `foss_repo_map` (`code-graph-build`, `method-param-context`, `query-symbol`).
2. **Structured SQLite Analysis Persistence, Covering/Partial Indexes, Ontology v2.0 & Pre-Aggregated `v_agent_*` Semantic Views (`harness/core/intelligence/analysis-store.mjs`, `ontology-core.json` v2.0.0 — Proprietary Core Only):**
   - Persists all analysis telemetry in 7 normalized SQLite tables (`analysis_runs`, `analysis_call_sites`, `analysis_reachability_dossiers`, `analysis_impact_blueprints`, `analysis_test_contracts`, `analysis_remediation_passes`, `analysis_metadata_kv`), unified `analysis_fts`, and transactional cache `mv_agent_context_snapshots` using `ON CONFLICT DO UPDATE` (zero cascade data loss), backed by 9 covering composite indexes, 3 targeted partial indexes, and WAL/64MB-cache/256MB-mmap PRAGMA tuning.
   - Extends the Operational Cyber Ontology to **v2.0.0** (`CodeSymbol`/`ApiEndpoint`/`ServiceMethod`/`DataTransferObject`, `LibraryCallSite`, `AnalysisDossier`, `TestContractEvidence`, `TestingPrinciple`, `RemediationPass`, `StrategyPivot`, 9 typed relations including `INVOKES_API`, `EXERCISES_SITE`, `KILLS_MUTANT_AT`, `TRIGGERED_PIVOT`) and adds 4 Closed-World SHACL-lite constraints (**`ONT-C07`** GR-010v2 call-site grounding, **`ONT-C08`** call-site mutant kill check, **`ONT-C09`** Track E Internal Nexus golden verification, **`ONT-C10`** OODA thrash-loop detection).
   - Exposes 5 pre-aggregated 1-query semantic views (`v_agent_architect_context`, `v_agent_test_architect_context`, `v_agent_remediator_pass_context`, `v_agent_reviewer_audit_context`, `v_org_library_method_exposure`) via internal-core-only `foss_query` actions (`agent-context`, `method-exposure`, `analysis-search`, `pass-history`), strictly blocked under `CYBER_CORE_EXPOSURE=thin-skill`.
3. **12 Industry Testing Design Principles (`P1`–`P12`), Zero Generic Patterns (`GR-010v2`) & Call-Site Mutation Sensitivity Check (`test-principles.mjs`, `test-generator.mjs`):**
   - Encodes 12 authoritative testing principles (*Behavior-First*, *Sociable Boundary & Real Target Library*, *Strict Method/Parameter Grounding*, *ISTQB EP/BVA*, *Branch/Exception Pinning*, *Feathers Characterization Lock*, *Differential Parity*, *Metamorphic/Property Invariants*, *Pact Wire Seams*, *CVE Dual-Mode Exploit/Absence Proof*, *FIRST/xUnit Hygiene*, and *Meta TestGen-LLM/ACH Mutation Sensitivity*) into concrete per-call-site test requirements (`TEST_SYNTHESIS_BRIEF.md`).
   - Enforces **Option A Zero-Generic Retirement**: blocks writing generic boilerplate scaffolds into repository test directories (`forbidGenericInTestDir: true` default in MCP tools), upgrades `GR-010` to **`GR-010v2`** (flagging generic CVE-string checks, absent demo routes/symbols, and missing method traceability), and runs **`runCallSiteMutationCheck()` (`P12` / `ONT-C08`)** injecting up to 2 targeted call-site mutants in a byte-exact rollback sandbox to prove generated tests fail when call-site behavior breaks (`mutantsKilled >= 1`).
4. **Runtime Feedback-Aware Dynamic OODA Remediation Loop & Live Portfolio DAG Mutation (`dynamic-remediation-loop.mjs`, `portfolio-scheduler.mjs`):**
   - Replaces static compile-once assumptions with a stateful SQLite-recorded Observe -> Diagnose -> Re-Plan -> Act -> Verify loop (`buildPassFeedbackPacket` linking failing symbols to `code-graph.sqlite` -> 0-token deterministic recovery first -> `@foss-remediation-architect` typed `StrategyPivotDirective` validated by `validateStrategyPivotDirective()` Policy Fence -> `ONT-C10` anti-thrash circuit breaker).
   - Supports dynamic mid-run pivots: `PIVOT_COMPANION_ALIGNMENT`, `PIVOT_TRANSITIVE_EXCLUSION_OR_LADDER`, `PIVOT_SPLIT_BATCH`, `PIVOT_ESCALATE_TRACK` (`C -> D` invoking `@foss-test-architect` mid-loop), `PIVOT_SYNTHESIZE_MISSING_TESTS`, `PIVOT_CODEMOD_OR_ADAPTER`, `PIVOT_PORTFOLIO_DAG_MUTATION`, and `TERMINATE_PARTIAL_OR_ESCALATE`.
   - `mutateDownstreamDagForUpstreamPivot()` dynamically updates downstream consumer strategies in `executeDagWithAdaptiveConcurrency` whenever an upstream Parent BOM fails or pivots mid-run.
5. **Lean Inferential Subagent Roster Introducing `@foss-remediation-architect` (`.opencode/agents/`):**
   - Adds read-only **`@foss-remediation-architect`** (`edit: deny`, `write: deny`, `FOSS_MCP_ROLE=architect`) to decouple strategic diagnosis/re-planning from tactical code editing (`@foss-remediator`), upgrades `@foss-test-architect` to enforce `P1`–`P12` + `GR-010v2` + `P12` mutant checks, and retains `foss-triage` / `foss-verifier` solely as backwards-compatible shims over deterministic `0`-token core tools.

---

## 5. Proven Polyglot E2E Benchmarks

All three stacks below were executed live end-to-end with **OpenCode v2.5.1** using the **global Skill + Plugin** and **zero files inside the target repositories**:

| Stack | Live Target Repo | CVEs Routed (Tracks A–E) | Non-Test Diff | Verified Test Oracle |
| :--- | :--- | :--- | :--- | :--- |
| **Java 17 / Spring Boot 3.2 (Maven)** | `hk-remittance-service` | `commons-io` (A), `commons-collections` (B), `commons-text` (C), `snakeyaml 1.33->2.2` (D), `commons-httpclient` (E) | 2 files, 23 lines | `mvnw clean test`: **25/25 passed** |
| **React 18 / Vite / Vitest (npm)** | `hk-remittance-portal` | `lodash` (A), `qs` (B), `axios 1.5.1->1.7.9` (C), `marked 3.0.8->12.0.2` (D), `url-regex` (E) | 2 source files (+ lockfile), 9 source lines | `vitest run`: **28/28 passed**, `vite build`: **pass** |
| **Python 3.14 / Flask / pytest (pip)** | `hk-remittance-flask-api` | `Jinja2` (A), `PyJWT` (B), `requests 2.30.0->2.32.3` (C), `mistune 0.8.4->3.0.2` (D), `ecdsa` (E) | 2 files, 11 lines | `pytest`: **39 passed, 1 skipped** (Track E gate), `pip check`: **clean** |

---

## 6. Next Guides
- **Install & Configure:** [docs/INSTALLATION.md](INSTALLATION.md)
- **Step-by-Step Operational Workflow:** [docs/workflow/remediation-workflow.md](workflow/remediation-workflow.md)
- **v3 Org-Wide Daily IQ Discovery, Ledger & Concurrency Spec:** [docs/superpowers/specs/2026-12-16-org-daily-iq-ledger-design.md](superpowers/specs/2026-12-16-org-daily-iq-ledger-design.md)
- **Industry Research Foundation:** [docs/research/2026-12-11-foss-remediation-industry-research.md](research/2026-12-11-foss-remediation-industry-research.md)
