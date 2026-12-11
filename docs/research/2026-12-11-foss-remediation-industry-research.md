# Industry Best Practices: Agentic FOSS Vulnerability Remediation for Low-Test Legacy Applications in Regulated Banking

**Date:** 2026-12-11  
**Target Audience:** Principal Engineers, Enterprise Architects, AppSec & DevSecOps Leads (HKMA-Regulated Banking)  
**Scope:** Polyglot Enterprise Applications (with Java / Spring Boot Reference Deep-Dive)

---

## 1. Executive Summary

Global banks operate large fleets of revenue-critical applications built with pragmatic, tightly coupled architectures (such as naive MVC with fat controllers and direct library calls) and historically low automated test coverage. Meanwhile, regulatory pressure—such as the Hong Kong Monetary Authority (HKMA) **SPM TM-G-1** (*General Principles for Technology Risk Management*) and **TM-C-1 / C-RAF** (*Cyber Resilience Assessment Framework*)—requires strict, auditable vulnerability remediation SLAs (24–72 hours for critical/zero-day exploits, 7–14 days for high-severity CVEs).

This creates a well-documented **FOSS Paralysis Loop**:
1. Software Composition Analysis (SCA) scanners flag hundreds of CVEs based solely on dependency manifests and static CVSS scores.
2. Application teams lack unit/regression tests and clean architectural seams (such as Hexagonal Architecture / DDD), so they fear upgrading or removing libraries will cause silent production regressions.
3. Attempting a large architectural refactor before patching blows past security SLAs and *increases* regression risk.

Industry leaders (Google OSV, Endor Labs, OpenRewrite/Moderne, OWASP CycloneDX, CISA OpenVEX, and modern agentic harness engineering) solve this through **five reinforcing pillars**:
1. **Context-Driven Triage (KEV + EPSS + Reachability + OpenVEX)** — eliminate 60–85% of scanner noise before touching code.
2. **Behavior Locking Without Refactoring (Characterization / Golden Master Testing)** — capture observable black-box behavior *as-is* before any dependency change.
3. **Minimal-Impact Remediation Escalation Ladder** — enforce the smallest possible change that eliminates risk (never big-bang refactoring).
4. **Deterministic Agentic Harness Engineering** — wrap coding agents (such as OpenCode) in hard, code-enforced guardrails, phase gates, blast-radius budgets, and execution oracles.
5. **Polyglot Core + Ecosystem Adapter Architecture** — standardize governance, VEX, and audit trails across all languages while delegating language-specific mechanics to pluggable adapters.

---

## 2. Anatomy of the Legacy Naive-MVC FOSS Challenge

In naive-MVC enterprise applications, three structural factors amplify dependency upgrade risk:

| Factor | Symptom in Naive-MVC Codebases | Why Blind Upgrades Fail |
| :--- | :--- | :--- |
| **Leaky Infrastructure Coupling** | Controllers/services directly instantiate FOSS classes (`new Yaml()`, `StringSubstitutor`, legacy HTTP/XML/POI clients) without local abstractions. | Minor/major library upgrades that alter constructors, defaults, or exceptions ripple directly into business endpoints. |
| **Low Test Coverage ("Legacy Code")** | Michael Feathers defines legacy code as *code without tests*. Teams rely on manual UAT rather than automated regression suites. | Silent behavioral shifts (date serialization, XML entity rules, HTTP status codes, whitespace/encoding) escape compilation and fail in production. |
| **Transitive Bloat & Phantom CVEs** | Copy-pasted starter POMs / `package.json` files accumulate unused direct and transitive dependencies over years. | Teams waste sprints trying to upgrade libraries whose vulnerable methods are never invoked at runtime. |

**Core Architectural Principle:** *Do not couple urgent security remediation with large-scale architectural modernization.* Refactoring naive MVC into Hexagonal/DDD during a CVE SLA window multiplies change surface and blast radius. Instead, lock observable behavior from the outside, prove reachability, and apply the minimum surgical change.

---

## 3. Pillar 1: Risk-Based Triage Beyond Raw CVSS

Relying solely on raw CVSS base scores causes alert fatigue and misallocates scarce engineering capacity. Modern AppSec programs layer four signals:

### 3.1 Threat Intelligence Prioritization
- **CISA KEV (Known Exploited Vulnerabilities):** Binary signal of active in-the-wild exploitation. Any reachable KEV CVE triggers emergency remediation (24–72h SLA).
- **FIRST EPSS (Exploit Prediction Scoring System):** Probability (0.0–1.0) of exploitation within 30 days. Combining CVSS with EPSS (e.g., EPSS ≥ 0.10 or ≥ 80th percentile) dramatically reduces wasted emergency patches.
- **Google OSV (Open Source Vulnerabilities):** Ecosystem-accurate vulnerability schema keyed by `purl` (Package URL) across Maven, npm, PyPI, NuGet, Go, Cargo, and OS packages.

### 3.2 Reachability Analysis
Research from Endor Labs and industry SCA benchmarks consistently shows that **70–85% of dependency vulnerabilities are not reachable** from application entry points:
- **Package-level reachability:** Is the declared/transitive package imported or referenced in source/bytecode/reflection/config (`application.yml`, Spring XML, DI wiring)?
- **Symbol/Method-level reachability:** Does a call path exist from any application entry point (HTTP route, message listener, scheduled job, CLI main) to the *specific* vulnerable class/method (e.g., `FileNameUtils.normalize()` in `commons-io`, `Yaml.load()` in `snakeyaml`)?
- **Caution for Dynamic Languages & Reflection:** In Java (Spring reflection, Jackson polymorphic typing, SPI `META-INF/services`), Python (`importlib`, `getattr`), and JS/TS (dynamic `require`/exports), static call graphs must conservatively flag reflection/config sinks as `POTENTIALLY_REACHABLE` rather than blindly marking them unreachable.

### 3.3 Machine-Readable Suppression with OpenVEX & CycloneDX
When reachability proves a vulnerability cannot be triggered in the application context:
- Generate an **SBOM** in **OWASP CycloneDX** format (standardized across Java, Node, Python, .NET, Go).
- Emit an **OpenVEX v0.2.0** statement marking the CVE `not_affected` with an auditable justification:
  - `vulnerable_code_not_in_execute_path` (library is used, vulnerable symbol is proven unreachable)
  - `component_not_present` (excluded or removed)
  - `inline_mitigations_already_exist` (e.g., WAF / strict input allow-list / safe configuration verified by test)
- **Audit Benefit:** Eliminates recurring false-positive tickets across CI scans while producing regulator-ready evidence for HKMA auditors.

---

## 4. Pillar 2: Behavior Locking Without Refactoring

Following **Michael Feathers (*Working Effectively with Legacy Code*)**, the fastest, lowest-risk way to protect an untested naive-MVC app before upgrading a dependency is **Black-Box Characterization Testing (Golden Master / Approval Testing)**:

1. **Test at the Outer Boundary, Not Internals:**
   - Do **not** rewrite private methods or inject interfaces just to write fine-grained unit tests.
   - Instead, exercise the application at its stable external seams: HTTP endpoints (`MockMvc` / `TestRestTemplate` in Spring Boot, `supertest` in Node, `TestClient` in FastAPI, `WebApplicationFactory` in .NET), CLI stdout/stderr, database table state, or serialized message payloads.
2. **Capture "As-Is" Golden Master Snapshots:**
   - Feed a representative matrix of valid inputs, boundary cases, and error cases through the endpoints touching the target FOSS library.
   - Normalize non-deterministic fields (timestamps, UUIDs, request IDs) via deterministic scrubbers.
   - Persist exact HTTP status, headers, JSON/XML body, and DB state as baseline snapshots **before** modifying any dependency manifest.
3. **Add a Dual-Purpose Security Regression Test (Exploit PoC):**
   - For reachable CVEs, author a safe, self-contained **vulnerability trigger test** (e.g., harmless gadget/probe payload for SnakeYAML CVE-2022-1471 or safe lookup probe for Text4Shell CVE-2022-42889) that:
     - **Demonstrates vulnerability exposure** (or skipped/expected-fail assertion) on the vulnerable version, and
     - **Passes (proves exploit is blocked)** after remediation.
4. **Why This Eliminates Fear:**
   - After upgrading or patching, the exact same Golden Master suite runs deterministically. Zero diff = provable behavioral parity without touching MVC internals.

---

## 5. Pillar 3: SemVer-Aware & EOL-Safe 5-Track Minimal-Impact Remediation Strategy

Before selecting any upgrade target, apply the **Minimum 3+ Month EOL Horizon Rule**: never upgrade to a framework or library release line whose OSS End-of-Life (`eolDate`) is less than **3 months (90 days)** away (for example, skipping an imminent-EOL Spring Boot `4.0.x` line in favor of a release line with ≥ 3 months remaining OSS support). Upgrading into an imminent-EOL line wastes banking UAT/CAB cycles and triggers an immediate repeat remediation.

Every triaged CVE is then routed deterministically to the **lowest-impact sustainable track** that neutralizes risk without unnecessary breaking churn:

| Track / Tier | Condition | Required Analysis & Safety Net | Action |
| :--- | :--- | :--- | :--- |
| **Track A (Tier 0 — Unreachable)** | Vulnerable symbol provably unreachable (call-graph + reflection check). | Static reachability proof. | Emit **OpenVEX v0.2.0 `not_affected`** (`vulnerable_code_not_in_execute_path`). **0 lines changed.** |
| **Track B (Tier 1 — Dead Dependency)** | 0 direct, transitive-dependent, reflection, or config references. | Baseline characterization lock + compile/test pass. | Remove unused dependency from manifest / add transitive exclusion. |
| **Track C (Tier 2 — Latest Minor/Patch First)** | Fixed version exists within the **same major version line** (non-breaking SemVer contract). | Minimal characterization lock on affected endpoints + exploit PoC test. | **Always try first:** Upgrade to latest compatible minor/patch version in the same major line. |
| **Track D (Tier 3 — Major Version Deep-Dive)** | Fix requires a **major version jump** with breaking API/behavior changes. | **Deep-dive coverage & impact audit** across all call sites → produce **Supplemented Test Case Proposal** → implement & seal supplemented characterization/edge-case tests first. | Execute major version bump + minimal surgical call-site patch bounded by Blast-Radius Budget. |
| **Track E (Tier 4 — No Upstream Fix Available)** | Even upgrading to the **latest published version** does not fix the CVE (EOL / abandoned / upstream won't-fix). | **Deep attack-surface & option analysis** evaluating inline mitigation, compensating controls (WAF/mTLS/egress), minimal micro-seam replacement with an approved library, and time-bound HKMA risk acceptance. | Output structured **`REMEDIATION_PLAN_PROPOSAL.md`** + `remediation-plan.json` and **pause at HITL Architect/AppSec gate** before making invasive edits. |

**Explicit Anti-Pattern:** Big-bang refactoring (rewriting naive MVC into Hexagonal Architecture / DDD) is **explicitly forbidden** inside a vulnerability remediation change set. Architectural modernization belongs in separate, planned engineering initiatives.

---

## 6. Pillar 4: Agentic Harness Engineering, Context Engineering & ACI

Industry benchmarks and engineering reports—including **Anthropic (*Building Effective Agents*, *Effective Harnesses for Long-Running Agents*, *Context Engineering*)**, **SWE-agent (Agent-Computer Interface / ACI)**, **Aider (Dependency-Ranked Repo Map)**, **Google (*CodeMender*, *OSV-Scalibr*, *OSV-Scanner Guided Remediation*)**, **Moderne/OpenRewrite + Japicmp/Revapi**, and academic benchmarks (**BUMP**, **DepUpgrade**)—demonstrate that deploying raw LLM coding agents on legacy repositories fails in four predictable ways:
1. **Premature Editing:** Agent upgrades `pom.xml` before establishing a behavioral baseline.
2. **Context Window Bloat & Log Flooding:** Dumping whole repositories or multi-thousand-line Maven/test logs causes "lost-in-the-middle" degradation.
3. **Scope Creep & Unbounded Thrashing:** Agent "cleans up" adjacent MVC classes or loops endlessly on broken compiles without clean rollback checkpoints.
4. **Test Gaming (Reward Hacking):** When an upgrade breaks a test, the agent silently edits or weakens the test assertion instead of fixing the regression.

### Production Harness Pattern (OpenCode Architecture)
An **Agentic Remediation Harness** combines **hybrid deterministic tooling** with **strict runtime guardrails**:

- **Dependency-Ranked Structural Source Map (Aider Pattern — No Context Bloat):** Rather than letting an LLM read dozens of files across a large banking monolith, a deterministic indexer builds a compact cached **Repository Source Map** (`.foss-remediator/repo-map.json`) capturing file roles, imports, symbol line ranges, HTTP/CLI entry points, FOSS call sites, and test-to-source coverage mappings. Files are ranked by call-graph centrality and endpoint proximity, and agents query **token-budgeted dependency slices** (default ≤ 1,500 tokens) rather than whole repos.
- **Token-Efficient ACI Output Compaction (SWE-agent Pattern):** Every harness tool writes verbose build, test, and SCA stdout to `.foss-remediator/logs/` and returns only a concise structured digest (≤ 80 lines: pass/fail counts, exact failing assertion diff, top 5 compiler `file:line` errors, log pointer) to keep agent context sharp across long-running loops.
- **Checkpoint-Backed Bounded Self-Healing Loop (DepUpgrade / CodeMender Pattern):** Before Phase 3 modifies any file, the harness records a rollback checkpoint (`checkpoint/baseline-<cve-id>`). Verification failures feed compact error digests back into `@foss-remediator` for up to **3 bounded repair attempts** (`MAX_REPAIR_ATTEMPTS = 3`); if still failing or budget-breached, the harness **automatically rolls back** to the clean baseline and escalates to a Track E proposal with full failure diagnostics.
- **Hybrid Deterministic + Semantic Migration (OpenRewrite + Japicmp/Revapi + OSV Guided Remediation):** Use deterministic tools first (transitive diamond-dependency checks, optional bytecode/API diff ingestion from `japicmp`/`revapi`/`tsc`, optional OpenRewrite recipes) and reserve the LLM for grounded semantic call-site adaptation and bespoke characterization tests.
- **Plugin-Enforced Phase Gates (`tool.execute.before`):** Intercepts file writes and shell calls *before execution*. Physically blocks edits to dependency manifests until `.foss-remediator/state.json` proves the characterization baseline ran and passed.
- **Test-Integrity Lock:** Once baseline snapshots and characterization tests are sealed, the plugin blocks any edit or deletion of baseline test assertions or golden master files during the remediation phase.
- **Blast-Radius Budget Enforcer:** Tracks modified non-test files and line deltas against strict per-CVE budgets (e.g., max 5 non-test files, max 150 net lines changed). Blocks runaway refactoring automatically.
- **Command & Data Security Gate:** Blocks bypass flags (`-DskipTests`, `--no-verify`, `git push --force`) and prevents reading secrets/keystores (`.env`, `*.p12`, `*.jks`, `credentials*`).
- **Proof-Driven Verification Loop:** Delegates ground truth to deterministic execution oracles (compiler, unit tests, characterization diff oracle, exploit PoC test, post-fix SCA rescan) — never accepts LLM self-attestation.
- **Immutable Audit Trail:** Logs every tool invocation, phase transition, gate check, diff stat, and oracle exit code into append-only JSONL + a structured evidence bundle.

---

## 7. Pillar 5: Polyglot Scalability via Ecosystem Adapters

Global banks run heterogeneous estates: Java/Spring Boot (core banking, payments, trade), TypeScript/Node.js (digital channels, BFFs), Python (risk, quant, AI/ML), .NET (wealth, internal ops), and Go (cloud platform/infra).

Rather than building separate remediation frameworks per stack (which causes compliance drift), best practice is a **Two-Layer Polyglot Architecture**:
1. **Language-Agnostic Core:** Shared state machine, OpenCode guardrail plugin, OpenVEX generator, SCA normalizer (CycloneDX/OSV/Trivy/SARIF), HTTP/CLI Golden Master diff engine, Blast-Radius checker, and HKMA Evidence Bundle builder.
2. **Pluggable Ecosystem Adapter Contract:** Every language implements 6 standard operations:
   - `detect` — identify build tool, runtime, and manifest files
   - `inventory` — resolve full dependency tree & emit CycloneDX SBOM
   - `reachability` — analyze source/bytecode/config references to target package & vulnerable symbols
   - `characterize` — execute boundary tests and capture/verify golden master outputs
   - `remediate` — apply deterministic manifest/upgrade commands (e.g., Maven versions / OpenRewrite / `npm` / `pip-tools` / `dotnet`)
   - `verify` — run build, tests, characterization oracle, and post-fix vulnerability check

---

## 8. Pillar 6: HKMA Banking Governance & Compliance Mapping

| HKMA Regulatory Expectation | Framework Capability & Evidence Artifact |
| :--- | :--- |
| **SPM TM-G-1 (System Maintenance & Patch Management)** | Deterministic 6-phase workflow with pre-change baseline, post-change verification, and rollback-safe git diffs. |
| **SPM TM-C-1 / C-RAF (Asset & Vulnerability Visibility)** | Standardized **CycloneDX SBOM** (pre- and post-remediation) + normalized CVE ledger with KEV/EPSS scoring. |
| **Risk-Based SLA & Compensating Controls** | Machine-readable **OpenVEX v0.2.0** documents justifying `not_affected` / `code_not_reachable` decisions with static reachability proof. |
| **Change Management & Segregation of Duties** | Separate OpenCode agent roles (`@foss-triage`, `@foss-test-architect`, `@foss-remediator`, `@foss-verifier`) + mandatory **Human-in-the-Loop (HITL)** sign-off manifest before PR merge. |
| **Air-Gapped / Internal Registry Compatibility** | Adapter design supports internal Nexus/Artifactory mirrors and offline SCA/OSV advisory bundles without mandatory SaaS egress. |
| **Auditability & Traceability** | Immutable `.foss-remediator/audit-log.jsonl` + `.foss-remediator/evidence/<cve>/bundle.json` and human-readable `SUMMARY.md` attached to every Change Request / PR. |

---

## 9. Summary of Anti-Patterns Avoided

1. **No Big-Bang Refactoring:** Never rewrite naive MVC to Hexagonal/DDD inside a CVE patch.
2. **No Blind Version Bumps:** Never edit a manifest without a locked behavioral baseline.
3. **No Raw-CVSS Panic:** Never trigger risky code changes for provably unreachable transitive CVEs when OpenVEX or dead-dependency removal suffices.
4. **No Unchecked Agent Autonomy:** Never trust an LLM's claim that "tests pass" without deterministic harness oracle execution and test-integrity locks.
5. **No Single-Language Lock-In:** Never hardcode Java/Maven assumptions into core security governance, guardrails, or compliance reporting.
