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
2. **SemVer Minor-First + Minimum 3+ Month OSS EOL Horizon (`GR-009`):** Always attempt the latest EOL-safe (`>= 90` days remaining OSS support) minor/patch fix within the current major version line first. Reject imminent-EOL branches (e.g., skip Spring Boot `4.0.x` in favor of `4.1.x`, or `marked 4.x` in favor of `12.x`).
3. **Reachability Before Patching (OpenVEX v0.2.0):** If static call-graph and symbol tracing proves the vulnerable function is never executed from any application entry point, emit a machine-readable OpenVEX `not_affected` attestation with **0 code edits**.
4. **Context-Efficient Structural Source Mapping:** Index the repository once into `.foss-remediator/repo-map.json` outside the LLM and query centrality-ranked dependency slices strictly bounded to `<= 1,500` tokens. Compact build/test logs to `<= 80` lines (SWE-agent ACI discipline).
5. **Test-First Confidence & Test-Integrity Locking (`GR-001`, `GR-002`):** Generate and execute characterization / Golden Master / wire-seam tests against the *unmodified baseline* first, seal them, and deterministically block any subsequent modification to sealed tests.
6. **Zero-Code Polyglot Extensibility:** Drive language detection, manifest parsing, comment-stripped reachability, route extraction, and confidence scoring from a declarative JSON registry (`adapters/registry.json` + repo-local `.foss-remediator/ecosystem.json`), plus standard SCA formats (CSV, Trivy, OSV-Scanner, CycloneDX, SARIF).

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
        LOADER["Adapter Loader<br/>adapters/registry.json + generic-adapter.mjs<br/>+ optional .foss-remediator/ecosystem.json"]
        MAP["Structural Source Map<br/>repo-map.json (<=1,500 token slices)"]
        TRIAGE["SCA Normalizer & 5-Track Router<br/>SemVer Minor-First + >=3m EOL"]
        TESTGEN["6-Dimension Confidence Test Generator<br/>& Readiness Scorer (>=80% gate)"]
        ORACLES["Verification Oracles & Evidence Bundler<br/>Golden Master, Blast Radius, OpenVEX, Reports"]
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

To give engineering and QA teams objective confidence before major upgrades (Track D) or EOL library removals (Track E), `harness/lib/test-generator.mjs` applies **6 industry-standard testing principles**:

1. **Characterization & Golden Master Testing** (*Michael Feathers, Working Effectively with Legacy Code*)
2. **Boundary & Wire-Contract Seams** (*Feathers' Object/Protocol Seams* & *Consumer-Driven Contract Testing / Pact*)
3. **Risk-Based Testing (RBT)** (*ISTQB* & *NIST SSDF RV.1/RV.2*)
4. **Equivalence Partitioning & Boundary Value Analysis (EP/BVA)** (*ISTQB*)
5. **Negative Security & Clean-Removal Verification** (*OWASP ASVS* & *NIST SSDF PW.4*)
6. **Anti-Tautology & Test-Integrity Locking (`GR-002`)**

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
