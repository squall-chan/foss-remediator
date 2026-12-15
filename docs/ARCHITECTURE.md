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
2. **Parallel External Reliable Search → Multi-Nexus Triage → SemVer Minor-First + `>= 3`-Month EOL (`GR-009`):** First search reliable external CVE fix sources (**OSV.dev**, **NVD**, **CISA KEV**, **FIRST EPSS**, plus **Sonatype IQ** with 10s failover) **in parallel** (deduplicated across CVEs and apps) for maximum efficiency; then triage those fixes concurrently against **all available Nexus / Artifactory registries** (supporting multiple internal/regional Nexus instances via `--nexus-urls` / `NEXUS_URLS`, conservatively honoring any corporate quarantine); always select the latest EOL-safe (`>= 90` days) same-major minor/patch version first and reject imminent-EOL branches (e.g., skip Spring Boot `4.0.x` in favor of `4.1.x`).
3. **Fail-Closed Reachability Before Patching (5-Layer Engine + OpenVEX v0.2.0):** Static analysis alone can miss Spring XML/YAML/SPI wiring, Jinja2 templates, cross-file wrappers, or reflection sinks. The 5-layer fail-closed engine only permits Track A (`OPENVEX_NOT_AFFECTED`) or Track B (`DEAD_DEPENDENCY_REMOVAL`) when all layers clear; any ambiguity or KEV/deserialization risk without runtime telemetry proof fails closed to `POTENTIALLY_REACHABLE` so production is never exposed by a false `UNREACHABLE` verdict.
4. **Default `main` Branch Checkout & Build + CPU/Memory Headroom Adaptive Concurrency:** Always check out and build from the **`main`** branch by default (`--base-branch main`, with clean fallback if a legacy repo uses `master` or specifies a CSV `branch` column), isolating all edits on `foss-remediate/<runId>` without mutating `main`. Within a Maven repo, Parent POMs and `<scope>import</scope>` BOMs are always evaluated before child dependencies so same-major parent bumps subsume child CVEs and strip stale pins cleanly. Across a multi-repo portfolio, the pre-scan scheduler **runs all applications in full parallel (`PARALLEL_SINGLE_WAVE`) whenever there are no Parent BOM dependencies** (switching to **Adaptive DAG Waves** when Parent BOM edges exist), and **automatically maximizes concurrency based on live CPU and memory headroom** (`--concurrency auto`) to optimize speed while dynamically scaling down under RAM/CPU pressure or registry throttling.
5. **Context-Efficient Structural Source Mapping:** Index the repository once into `.foss-remediator/repo-map.json` outside the LLM and query centrality-ranked dependency slices strictly bounded to `<= 1,500` tokens. Compact build/test logs to `<= 80` lines (SWE-agent ACI discipline).
6. **Test-First Confidence, Mock Object Isolation & Test-Integrity Locking (`GR-001`, `GR-002`):** Generate and execute characterization / Golden Master / wire-seam tests against the *unmodified baseline* first, using **mock objects** as simulated stand-ins for external dependencies (databases, network APIs, file systems) so tests run deterministically offline, return predictable data, and verify how the code called those dependencies—while keeping the upgraded/replaced FOSS library itself real. Seal baseline tests and deterministically block any subsequent modification (`GR-002`).
7. **Zero-Code Polyglot Extensibility:** Drive language detection, manifest parsing, comment-stripped reachability, route extraction, and confidence scoring from a declarative JSON registry (`adapters/registry.json` + repo-local `.foss-remediator/ecosystem.json`), plus standard SCA formats (CSV, Trivy, OSV-Scanner, CycloneDX, SARIF).
8. **NEVER Static-Only Verification — Mandatory Best-Effort Real Build With Evidence (`STOP-003`) & Live Progress Heartbeat:** Static manifest or SCA parsing alone is **NEVER** sufficient to verify a CVE fix. Every application must attempt a **real native build and test execution** with best-effort (`verifyBuild = true` by default across CLI, MCP, and OpenCode plugins — e.g., `mvnw clean test`, `npm test && npm run build`, `pytest`, or profile build/test commands), recording concrete `buildEvidence` (exit code, duration, log file path, excerpt) in `state.json`, `audit-log.jsonl`, `HUMAN_REVIEW_REPORT.md`, and `EXECUTIVE_PORTFOLIO_SUMMARY.md`. If a build fails or hits Nexus quarantine, execution never stops midway, reports are still emitted, and `buildVerified` / `prReady` are explicitly marked `false` (no fake `STATIC_VERIFIED_NO_BUILD` pass). During parallel runs, real-time progress milestones and periodic **`[ALIVE]` liveness heartbeats** (default every 5s showing active workers, stage, elapsed time, and free RAM) stream to `stderr` and persist to `<outDir>/portfolio-run.log` so operators always have live visibility.

---

## 3. System Architecture Overview

The solution uses a **2-Part Global Distribution Architecture** (plus a CI gate backstop) so **zero remediation files are ever copied into target application repositories**—all run state and audit artifacts are isolated under `<target-repo>/.foss-remediator/`.

```mermaid
flowchart TB
    subgraph Inputs["CI / AppSec Inputs"]
        CSV["CI SAST/SCA CSV<br/>(github_url, cve_id)"]
        SCA["Trivy / OSV / CycloneDX / SARIF"]
        OV["Optional Enterprise Feeds<br/>(FOSS_CATALOG_DIR)"]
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

    subgraph TargetRepo["Target Application Repository (Any Language / Framework)"]
        APP["App Source & Manifest<br/>(Java, React, Python, Go, Rust, .NET, Ruby, PHP, Custom)"]
        ARTIFACTS[".foss-remediator/evidence/<br/>HUMAN_REVIEW_REPORT.md + EXECUTIVE_REVIEW_BRIEF.md<br/>+ OpenVEX + Proposals + audit-log.jsonl"]
    end

    CSV --> TRIAGE
    SCA --> TRIAGE
    OV --> TRIAGE
    SKILL --> Core
    PLUGIN --> Core
    PLUGIN -->|"Deterministic Pre/Post Hooks"| APP
    Core --> APP
    ORACLES --> ARTIFACTS
    REVIEWER -->|"Read-Only Audit (Diff + Tests + Report)"| ARTIFACTS
```

---

## 4. Key Architectural Subsystems

### 4.1 Why 2-Part Global Packaging (Portable Skill + Deterministic Plugin)?

| Layer | Packaging Standard | Execution Model | Responsibility |
| :--- | :--- | :--- | :--- |
| **Part 1 — Portable Agent Skill** | `agentskills.io` (`packages/foss-remediator-skill/`) | **Probabilistic** (progressive-disclosure `SKILL.md` + `references/` + standalone `scripts/cli.mjs`) | Portable workflow guidance, engineering principles, and standalone CLI runnable in any agent or CI pipeline with zero per-repo install. |
| **Part 2 — Global OpenCode v2 Plugin** | `@hkbank/opencode-foss-guardrail` (`packages/opencode-foss-guardrail/`) | **Deterministic** (`context.tool.hook("execute.before" \| "execute.after")`) | Hard out-of-band enforcement of `GR-001`..`GR-009`, 8 pinned `foss_*` tools, and tamper-evident `.foss-remediator/audit-log.jsonl`. |
| **Part 3 — CI PR Backstop** | `scripts/cli.mjs` in CI pipeline | **Deterministic** | Re-verifies blast radius, confidence score, and SCA clearance before merge—protecting even non-OpenCode sessions. |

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
3. **CPU & Memory Headroom + Heterogeneous Per-Repo RAM + AIMD Concurrency Governor (`--concurrency auto`):** Samples live host CPU parallelism/load and free RAM (`computeAdaptiveConcurrencyFromHeadroom()`) to **maximize concurrency safely for speed**—reserving `>= 15%` RAM (min `1 GB`) and 1 OS core while accounting for per-repo memory footprints (`256 MB` static triage, `768 MB` Node/Python builds, `1,536 MB` JVM/Maven builds so non-JVM apps in mixed portfolios are never penalized by JVM budgets). Re-evaluates headroom live mid-wave (`HEADROOM_THROTTLE_DOWN`) and combines with TCP-style AIMD throttling on Nexus `429`/5xx or worker errors.
4. **Default `main` Branch Checkout & Bare Git Mirror Pool (`repo-manager.mjs`):** Uses non-blocking `acquireRepoAsync()` with copy-on-write reflinks (`COPYFILE_FICLONE`) and an optional persistent local bare mirror pool (`--mirror-dir` / `FOSS_GIT_MIRROR_DIR`) + `git worktree add` explicitly anchored to **`main`** by default (falling back cleanly if a legacy repo uses `master` or specifies a CSV `branch`).

### 4.10 Fault-Tolerant Parallel Vulnerability Intelligence & Multi-Nexus Triage (`advisory-lookup.mjs`, `nexus-registry.mjs`, `sonatype-iq.mjs`, `intel-prefetch.mjs`)

- **Parallel External Reliable Search First (`lookupReliableCveFixesBatch`):** Deduplicates CVEs across each app and the shared portfolio cache, querying **OSV.dev** + **CISA KEV** + **FIRST EPSS** (and **NVD API v2** on OSV miss) **concurrently** for low-latency triage.
- **Parallel Multi-Nexus Triage (`queryNexusAvailableVersionsBatch`):** Supports one or **multiple internal/external Nexus & Artifactory registries** (`--nexus-urls` / `NEXUS_URLS`, comma-separated `--nexus-url`), querying all configured registries in parallel per package, merging available non-quarantined versions, and fail-safe excluding any version quarantined in *any* corporate Nexus Firewall.
- **Zero Hardcoded Internal URLs:** Sonatype IQ URLs are parsed dynamically from CSV links (preserving custom ports and reverse-proxy subpaths like `/nexus-iq`) or provided explicitly via `--iq-url` / `SONATYPE_IQ_URL`.
- **10-Second Timeout Guard & Portfolio-Wide Circuit Breaker:** If Sonatype IQ does not respond within **10 seconds** (`SONATYPE_IQ_TIMEOUT_MS=10000`) or hits a sandbox network error (`ENOTFOUND`/`ECONNREFUSED`/`ETIMEDOUT`), the origin circuit breaker trips immediately so remaining apps skip dead IQ hosts in `0ms`, and the engine automatically fails over to parallel external reliable intel (**OSV.dev** / **NVD** / **KEV** / **EPSS**).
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
- **Industry Research Foundation:** [docs/research/2026-12-11-foss-remediation-industry-research.md](research/2026-12-11-foss-remediation-industry-research.md)
