# Design Document: Polyglot Minimal-Impact FOSS Vulnerability Remediation Framework for OpenCode

**Date:** 2026-12-11  
**Status:** Baseline Architecture Spec (Evolved & Extended by [v3 Daily IQ Ledger Spec](2026-12-16-org-daily-iq-ledger-design.md), [v4 Global Ontology/Graph Spec](2026-12-16-global-v4-ontology-graph-design.md), and [v6–v7 3-Tier PR Delivery, Dynamic OODA & Inferential-Computational ROI Spec](2026-12-22-v7-tiered-pr-delivery-dynamic-ooda-spec.md))  
**Target Repository:** `d:\Projects\foss-remediator`  
**Related Research:** [Industry Research Report](../../research/2026-12-11-foss-remediation-industry-research.md)

---

## 1. Intent and Why

Application engineering teams in global HKMA-regulated banks rely extensively on Free and Open Source Software (FOSS) libraries across polyglot estates (Java/Spring Boot, Node.js/TypeScript, Python, .NET, Go). Many production applications use naive-MVC architectures with tightly coupled dependency calls and low automated test coverage. Consequently, teams fear that upgrading or removing vulnerable FOSS libraries will silently break production functionality.

This project builds a **polyglot, OpenCode-native agentic remediation framework, guardrail plugin, verification harness, and workflow** designed around one governing principle:

> **Remediate FOSS vulnerabilities with minimal impact and provable behavioral parity — no big-bang refactoring.**

To prove the framework end-to-end, we ship a complete, runnable **Java / Spring Boot naive-MVC banking application** (`examples/java-springboot-remittance/`) alongside a full `java-maven` ecosystem adapter and reproducible verification demo covering four real-world CVE outcomes.

---

## 2. Goals, Non-Goals, and Anti-Goals

### Goals
1. **CI SAST/SCA CSV Portfolio Intake:** Accept a CI-exported CSV spreadsheet containing application GitHub URLs and CVE numbers (minimal 2-column `github_url,cve_id` or rich CI exports), automatically enrich each CVE (via local air-gapped advisory catalog + optional OSV lookup), group CVEs per repository, isolate each repo on a clean remediation branch, and emit a round-trip **Portfolio Remediation CSV & Executive Summary** for AppSec/InfoSec tracking.
2. **Context-Efficient Repository Source Map & Token-Budgeted ACI (`repo-map.mjs` + `foss-repo-map.ts`):** Following Aider's dependency-ranked RepoMap and SWE-agent's Agent-Computer Interface (ACI) principles, build a cached, deterministic structural source map (`.foss-remediator/repo-map.json`) outside the LLM—ranking files by call-graph centrality and endpoint proximity—so OpenCode agents query **token-budgeted dependency slices (default ≤ 1,500 tokens)**. Likewise, all harness/tool execution logs (Maven/test/SCA stdout) are written to `.foss-remediator/logs/` while returning only compact structured digests (≤ 80 lines) to prevent context window bloat.
3. **Polyglot Core Governance:** Language-agnostic OpenCode skills, specialized agents, slash commands, custom tools, guardrail plugin, and deterministic CLI harness usable across Java, Node.js, Python, .NET, and Go.
3. **SemVer-Aware & EOL-Safe Minimal-Impact 5-Track Remediation Engine:** Automatically evaluate version-upgrade semantics AND remaining OSS support horizon (**Minimum 3+ Month EOL Policy**: `minEolMonths = 3` / 90 days, configurable) to choose the lowest-risk sustainable path:
   - **EOL Horizon Filter (Applied Before Every Upgrade Selection):** Reject any candidate target version whose OSS End-of-Life (`eolDate`) is less than **3 months (90 days)** away (e.g., skipping an imminent-EOL line like Spring Boot `4.0.x` in favor of the next supported line with ≥ 3 months remaining support). If skipping an imminent-EOL line requires a breaking upgrade, automatically escalate to Track D; if no ≥ 3-month-supported fix exists, route to Track E.
   - **Track A (Tier 0 — Unreachable):** Vulnerable symbol proven unreachable → emit OpenVEX `not_affected` (0 edits).
   - **Track B (Tier 1 — Dead Dependency):** 0 references across repo & dependency tree → baseline lock + safe removal.
   - **Track C (Tier 2 — Latest Minor/Patch First):** Fixed version with ≥ 3 months remaining EOL exists within the **same major version line** (non-breaking) → **always try this first** with fast-path characterization lock + version bump.
   - **Track D (Tier 3 — Major Upgrade Deep-Dive):** Fix (with ≥ 3 months remaining EOL) requires a **major version jump** (breaking changes) → mandatory deep-dive into repository **test coverage & breaking-API impact**, produce **`COVERAGE_IMPACT_AND_TEST_PROPOSAL.md`** with supplemented test cases to guarantee zero regression, seal all supplemented tests before touching the manifest, then apply bounded surgical call-site patch.
   - **Track E (Tier 4 — No Upstream Fix Available):** Even upgrading to the **latest published version** does not fix the CVE (or all fixed lines are EOL / < 3 months remaining support) → deep attack-surface & option analysis producing **`REMEDIATION_PLAN_PROPOSAL.md`** + `remediation-plan.json` (comparing inline mitigation, compensating controls, approved replacement via micro-seam wrapper, and time-bound risk acceptance), pausing cleanly at **`PROPOSAL_READY`** for Architect/AppSec sign-off.
4. **Code-Enforced Safety Guardrails in OpenCode:** Physically block premature manifest edits, major upgrades without a coverage/impact deep-dive, unauthorized code edits on `NO_FIX` CVEs, test-assertion weakening, out-of-scope refactoring (blast-radius budget), secret/keystore access, and test-skipping flags via an OpenCode plugin (`tool.execute.before` / `tool.execute.after`).
5. **Black-Box Behavior Locking Without Refactoring:** Generate and verify Golden Master / Characterization snapshots at external application boundaries (HTTP/CLI/DB) before modifying any dependency.
6. **HKMA-Aligned Banking Auditability:** Produce immutable JSONL audit logs, CycloneDX SBOM diffs, OpenVEX v0.2.0 statements, coverage/impact reports, no-fix remediation proposals, blast-radius reports, and a Change Request / PR evidence bundle with Human-in-the-Loop (HITL) approval gates.
7. **End-to-End Runnable Java Spring Boot Demonstration:** A realistic HK banking naive-MVC Spring Boot application with minimal pre-existing unit tests and **5 distinct real CVEs** (one per Track A–E), driven directly from a sample CI CSV report (`examples/sample-ci-scan-report.csv`).

### Non-Goals
- Full architectural refactoring from naive MVC to Hexagonal Architecture / DDD.
- Autonomous production merging/deployment without human sign-off (HITL PR approval is mandatory).
- Replacing enterprise SCA SaaS platforms (Snyk, Black Duck, Nexus IQ, Endor Labs); instead, this framework *ingests* their standardized outputs (CycloneDX, OSV, Trivy, SARIF, or normalized advisory JSON).
- Shipping full production implementations of every non-Java adapter runtime (we ship a complete, runnable `java-maven` adapter plus runnable-contract blueprint adapters for `node-npm`, `python-pip`, and `dotnet-nuget`).

### Anti-Goals (Failure Even If It Technically Works)
- **Refactoring Creep:** Changing unrelated controllers, services, DTOs, or package layouts while remediating a CVE.
- **Test Gaming:** Deleting, skipping, or weakening baseline characterization tests to make a broken upgrade pass.
- **LLM Self-Attestation:** Marking a CVE "verified" without deterministic harness execution confirming compilation, characterization parity, exploit mitigation, and post-fix SCA clearance.
- **Java Lock-In in Core:** Hardcoding Maven, `pom.xml`, or JUnit paths inside core OpenCode skills, guardrail plugins, or audit/VEX tools.

---

## 3. Constraints

1. **OpenCode Native Compliance:**
   - Configuration: `opencode.json` (`$schema: https://opencode.ai/config.json`)
   - Plugins: `.opencode/plugins/*.ts` implementing `Plugin` from `@opencode-ai/plugin` using `tool.execute.before` and `tool.execute.after` hooks.
   - Custom Tools: `.opencode/tools/*.ts` using `tool()` and `tool.schema` (Zod) from `@opencode-ai/plugin`.
   - Skills: `.opencode/skills/<skill-name>/SKILL.md` with YAML frontmatter (`name`, `description`).
   - Agents: `.opencode/agents/<agent-name>.md` with YAML frontmatter (`description`, `mode`, `permission`, `tools`).
   - Commands: `.opencode/commands/<cmd>.md` with YAML frontmatter (`description`, `agent`) and `$ARGUMENTS`.
2. **Local Execution Environment Constraints:**
   - Host OS: Windows (PowerShell 5.1) — all harness scripts and adapters MUST be cross-platform (Node.js ESM `.mjs` / `.ts` using `path` / `child_process` without bash-only assumptions) so they work identically on Windows, macOS, and Linux CI runners.
   - Installed runtimes: JDK 17, Node.js, npm, Git. Global `mvn` is NOT guaranteed on PATH, so the Java Spring Boot example MUST include a working Maven Wrapper (`mvnw` + `mvnw.cmd` + `.mvn/wrapper/maven-wrapper.properties`) or fallback download-free/standard Maven Wrapper setup.
3. **Banking Environment Reality:**
   - Must work offline/air-gapped for SCA analysis (support local advisory JSON / OSV / Trivy / CycloneDX files without requiring live cloud API keys).
   - Must never exfiltrate secrets or read `.env` / keystore files (`*.jks`, `*.p12`, `*.pem`, `*.key`).

---

## 4. Approaches Considered

| Approach | Description | Trade-offs | Decision |
| :--- | :--- | :--- | :--- |
| **Approach 1: Polyglot Core + Pluggable Ecosystem Adapters (Minimal-Impact)** | Language-agnostic OpenCode core (state machine, guardrail plugin, VEX/SCA/Golden-Master/Audit tools, skills, agents) + standardized 6-hook adapter contract (`java-maven` fully runnable; `node-npm`, `python-pip`, `dotnet-nuget` blueprints) + minimal-impact 5-tier ladder. | Slightly more upfront contract design, but single unified governance & audit model across all bank languages with zero big-bang refactor risk. | **Selected** |
| **Approach 2: Thin Wrapper Over External AST/SCA Engines** | Minimal OpenCode skills invoking external commercial/Java-centric CLIs (OpenRewrite/Moderne, Diffblue, Snyk) via bash. | Breaks down outside Java, poor fit for air-gapped banking networks, cannot design bespoke characterization harnesses for naive MVC. | Rejected |
| **Approach 3: Monolithic Stack-Specific OpenCode Packs** | Separate self-contained repos per language (`opencode-foss-java`, `opencode-foss-node`, etc.). | Governance, VEX format, and compliance guardrails rapidly drift across squads. | Rejected |

---

## 5. System Architecture

### 5.1 High-Level Architecture

```mermaid
flowchart TD
    CSV["CI SAST/SCA CSV Spreadsheet<br/>(github_url, cve_id, optional metadata)"] --> INTAKE
    SCA["Optional Repo-Level SCA/SBOM<br/>(CycloneDX / OSV / Trivy / SARIF)"] --> INTAKE
    INTAKE["CSV Portfolio Intake & Repo Manager<br/>(Group by repo, CVE catalog/OSV enrich,<br/>isolated clone + remediation branch)"] --> ORCH

    subgraph OPENCODE["Layer 1: Polyglot OpenCode Extension Suite (.opencode/)"]
        ORCH["@foss-orchestrator<br/>(Primary Agent + /foss-* Commands)"]
        GUARD["foss-guardrail.ts Plugin<br/>(tool.execute.before / after:<br/>Phase Gate, Blast Radius, Test Lock, Secrets, Audit)"]
        SKILLS["5 Universal Skills<br/>(Workflow, Triage/VEX, Characterization,<br/>Minimal Remediation, Verification Gate)"]
        SUBS["4 Specialized Subagents<br/>(@foss-triage, @foss-test-architect,<br/>@foss-remediator, @foss-verifier)"]
        TOOLS["7 Custom OpenCode Tools<br/>(foss-state, foss-repo-map, foss-sca, foss-impact,<br/>foss-vex, foss-golden-master, foss-audit)"]
    end

    ORCH --> SUBS
    SUBS --> SKILLS
    SUBS --> TOOLS
    GUARD -.intercepts every tool call.-> SUBS

    subgraph HARNESS["Layer 2: Deterministic Polyglot Harness (harness/)"]
        CLI["harness/cli.mjs<br/>(State Machine, Golden Master Diff,<br/>OpenVEX Builder, Blast-Radius Checker,<br/>Evidence Bundle Generator)"]
        REG["Adapter Registry<br/>(adapters/schema/adapter.schema.json)"]
    end

    TOOLS --> CLI
    CLI --> REG

    subgraph ADAPTERS["Layer 3: Pluggable Ecosystem Adapters (adapters/)"]
        JAVA["java-maven<br/>(Full Runnable Adapter)"]
        NODE["node-npm<br/>(Blueprint Adapter)"]
        PY["python-pip<br/>(Blueprint Adapter)"]
        DOTNET["dotnet-nuget<br/>(Blueprint Adapter)"]
    end

    REG --> JAVA
    REG --> NODE
    REG --> PY
    REG --> DOTNET

    subgraph EXAMPLE["Layer 4: Reference Application & End-to-End Demo"]
        APP["examples/java-springboot-remittance/<br/>(Naive-MVC Spring Boot App, 4 Real CVEs,<br/>Minimal Pre-existing Tests)"]
        DEMO["harness/run-java-demo.mjs<br/>(Reproducible End-to-End Verification Runner)"]
    end

    JAVA --> APP
    DEMO --> CLI
    DEMO --> APP
```

### 5.2 Repository Layout

```text
foss-remediator/
├── opencode.json                                 # Root OpenCode config (plugins, agents, permissions)
├── package.json                                  # Root Node/TS workspace scripts & harness tests
├── README.md                                     # Executive overview, quickstart, architecture guide
├── docs/
│   ├── research/
│   │   └── 2026-12-11-foss-remediation-industry-research.md
│   ├── superpowers/specs/
│   │   └── 2026-12-11-foss-remediator-design.md
│   └── workflow/
│       └── remediation-workflow.md               # Detailed 6-phase SOP & HKMA compliance mapping
├── .opencode/
│   ├── package.json                              # Plugin/tool dependencies (@opencode-ai/plugin, zod)
│   ├── plugins/
│   │   └── foss-guardrail.ts                     # Hard policy guardrails + JSONL audit hook
│   ├── tools/
│   │   ├── foss-state.ts                         # Workflow phase & CVE queue state manager
│   │   ├── foss-repo-map.ts                      # Compact structural source map & token-budgeted dependency slice tool
│   │   ├── foss-sca.ts                           # Polyglot CSV/SCA/SBOM ingestion, SemVer/EOL track classifier & reachability
│   │   ├── foss-impact.ts                        # Major-upgrade coverage/impact analyzer & No-Fix remediation plan proposer
│   │   ├── foss-vex.ts                           # OpenVEX v0.2.0 statement generator & validator
│   │   ├── foss-golden-master.ts                 # Black-box HTTP/CLI snapshot capture & diff oracle
│   │   └── foss-audit.ts                         # Blast-radius checker & HKMA evidence bundler
│   ├── skills/
│   │   ├── foss-remediation-workflow/SKILL.md    # Master 6-phase workflow & SemVer-aware 5-track strategy
│   │   ├── foss-triage-and-vex/SKILL.md          # KEV/EPSS + reachability + SemVer minor/major/no-fix routing + OpenVEX
│   │   ├── characterization-testing/SKILL.md     # Golden Master, supplemented test design (Major), & exploit PoC guide
│   │   ├── minimal-impact-remediation/SKILL.md   # Minor-first bump, bounded major call-site fix, & No-Fix remediation proposal
│   │   └── verification-and-audit-gate/SKILL.md  # Deterministic oracle & HITL PR evidence gate
│   ├── agents/
│   │   ├── foss-orchestrator.md                  # Primary coordinator
│   │   ├── foss-triage.md                        # Read-only SCA & reachability analyst
│   │   ├── foss-test-architect.md                # Test-only characterization & PoC author
│   │   ├── foss-remediator.md                    # Blast-radius-bounded minimal patcher
│   │   └── foss-verifier.md                      # Independent oracle runner & sign-off auditor
│   └── commands/
│       ├── foss-batch.md                         # /foss-batch <ci-scan-report.csv> (multi-repo CSV intake)
│       ├── foss-run.md                           # /foss-run <target-dir> [cve-id]
│       ├── foss-triage.md                        # /foss-triage <target-dir>
│       ├── foss-characterize.md                  # /foss-characterize <target-dir> <cve-id>
│       ├── foss-remediate.md                     # /foss-remediate <target-dir> <cve-id>
│       └── foss-verify.md                        # /foss-verify <target-dir> <cve-id>
├── harness/
│   ├── cli.mjs                                   # Polyglot deterministic CLI entrypoint
│   ├── data/
│   │   ├── cve-catalog.json                      # Air-gapped CVE -> purl/affected/fixed/CVSS/KEV/EPSS catalog
│   │   ├── eol-lifecycle.json                    # OSS support/EOL lifecycle table (enforces >= 3 months remaining EOL)
│   │   └── vulnerable-symbols.json               # Extensible CVE -> vulnerable symbol/reflection mapping registry
│   ├── lib/
│   │   ├── csv-intake.mjs                        # RFC-4180 CI CSV parser, header alias normalizer, repo grouper, portfolio CSV writer
│   │   ├── repo-manager.mjs                      # Safe git clone/branch isolation & offline --repo-map resolver
│   │   ├── repo-map.mjs                          # Deterministic polyglot structural source map, call-graph slicer & token-budgeted queries
│   │   ├── state-machine.mjs                     # Phase transitions & lockfile state
│   │   ├── policy-engine.mjs                     # Pure guardrail evaluation logic (shared with TS plugin!)
│   │   ├── sca-normalizer.mjs                    # Normalizes CSV/CycloneDX/OSV/Trivy/SARIF + SemVer Minor/Major/No-Fix routing
│   │   ├── impact-analyzer.mjs                   # Coverage & breaking-API deep-dive + supplemented test & no-fix plan generator
│   │   ├── openvex.mjs                           # OpenVEX v0.2.0 builder & schema checker
│   │   ├── golden-master.mjs                     # Deterministic HTTP/JSON snapshot scrubber & differ
│   │   ├── blast-radius.mjs                      # Git diff parser & budget enforcer
│   │   ├── evidence-bundler.mjs                  # Generates bundle.json, SUMMARY.md, PR_DESCRIPTION.md
│   │   └── adapter-loader.mjs                    # Auto-detects ecosystem & dispatches to adapter
│   ├── run-java-demo.mjs                         # End-to-end automated verification runner driven by sample CI CSV
│   └── tests/                                    # Node built-in test runner (`node --test`) suite
│       ├── csv-intake.test.mjs
│       ├── repo-map.test.mjs
│       ├── policy-engine.test.mjs
│       ├── openvex.test.mjs
│       ├── golden-master.test.mjs
│       ├── sca-normalizer.test.mjs
│       ├── blast-radius.test.mjs
│       └── java-adapter.test.mjs
├── adapters/
│   ├── schema/
│   │   └── adapter.schema.json                   # Formal contract for all language adapters
│   ├── java-maven/
│   │   ├── adapter.json                          # Manifest patterns, commands, test path globs
│   │   ├── adapter.mjs                           # Full runnable Java/Maven implementation
│   │   └── SKILL-SUPPLEMENT.md                   # Java/Spring Boot specifics (BOM, MockMvc, OpenRewrite)
│   ├── node-npm/
│   │   ├── adapter.json                          # Blueprint Node/TS manifest & command config
│   │   ├── adapter.mjs                           # Detect, inventory, static import reachability
│   │   └── SKILL-SUPPLEMENT.md                   # npm/pnpm overrides, Supertest/Vitest characterization
│   ├── python-pip/
│   │   ├── adapter.json                          # Blueprint Python manifest & command config
│   │   ├── adapter.mjs                           # Detect, inventory, static AST/import reachability
│   │   └── SKILL-SUPPLEMENT.md                   # pip/uv/poetry constraints, pytest/ApprovalTests
│   └── dotnet-nuget/
│       ├── adapter.json                          # Blueprint .NET manifest & command config
│       ├── adapter.mjs                           # Detect, inventory, `.csproj`/using reachability
│       └── SKILL-SUPPLEMENT.md                   # NuGet CPM, WebApplicationFactory/Verify.NET
└── examples/
    ├── sample-ci-scan-report.csv                 # Sample bank CI SAST/SCA CSV (github_url, cve_id, optional columns)
    └── java-springboot-remittance/               # Runnable HK Banking Naive-MVC Example (Vulnerable Baseline)
        ├── pom.xml                               # Spring Boot 3.2.5 + 5 real vulnerable FOSS deps (Tracks A–E)
        ├── mvnw / mvnw.cmd / .mvn/               # Maven Wrapper for zero-prereq execution
        ├── sca-report.json                       # Realistic SCA/OSV vulnerability feed for offline triage
        ├── golden-master-scenarios.json          # Boundary HTTP scenarios for characterization lock
        ├── src/main/java/com/hkbank/remittance/
        │   ├── RemittanceApplication.java
        │   ├── controller/RemittanceController.java  # Naive fat MVC controller (direct FOSS & repo usage)
        │   ├── service/FxRuleService.java            # Direct SnakeYAML 1.33 unsafe deserialization (CVE-2022-1471 - Major 1.x->2.x)
        │   ├── service/NotificationService.java      # Direct Commons Text 1.9 StringSubstitutor (CVE-2022-42889 - Minor 1.9->1.12.0)
        │   ├── service/AttachmentService.java        # Uses Commons IO 2.6 FileUtils ONLY (CVE-2021-29425 - Unreachable -> OpenVEX)
        │   ├── service/LegacyRateFeedClient.java     # Uses EOL commons-httpclient 3.1 (CVE-2014-3577 - No upstream fix!)
        │   ├── model/RemittanceOrder.java
        │   ├── model/FxRuleConfig.java
        │   └── repository/RemittanceRepository.java
        ├── src/main/resources/application.properties # Properties config (avoids Spring YamlPropertySourceLoader coupling to SnakeYAML version)
        ├── src/test/java/com/hkbank/remittance/
        │   └── RemittanceApplicationTests.java       # Deliberately minimal: 1 context-load smoke test only
        └── remediation-reference/                    # Reference post-remediation patches & characterization tests
            ├── README.md                             # Step-by-step walkthrough for human & OpenCode operators
            └── expected-characterization/            # Golden Master test templates used by demo runner
```

---

## 6. Core Workflow & State Machine

Every remediation session tracks state in `<target-repo>/.foss-remediator/state.json`. **Our call (per-CVE scoping):** State, blast-radius budgets, and evidence folders are tracked **per CVE** (`cves: Record<cveId, CveState>` + `activeCveId`) inside the session so a multi-CVE run processes the prioritized queue sequentially without cross-CVE lock conflicts, and can additionally emit a rolled-up session summary.

```mermaid
stateDiagram-v2
    [*] --> IDLE
    IDLE --> TRIAGED: Phase 1 - Source Map, SCA/CSV Ingest, Reachability & SemVer/EOL Classification
    TRIAGED --> VERIFIED: Track A (Tier 0 - Unreachable -> OpenVEX not_affected)
    TRIAGED --> PROPOSAL_READY: Track E (Tier 4 - No Upstream Fix -> Deep Analysis & 5-Option Plan Proposal)
    TRIAGED --> IMPACT_ASSESSED: Track D (Tier 3 - Major Upgrade -> Coverage, Transitive & API Impact Deep-Dive)
    TRIAGED --> BASELINE_LOCKED: Track B / Track C (Tier 1 Dead Removal or Tier 2 Minor/Patch First -> Baseline Passes)
    IMPACT_ASSESSED --> BASELINE_LOCKED: Supplemented Characterization & Edge-Case Tests Implemented and Sealed
    BASELINE_LOCKED --> REMEDIATED: Phase 3 - Checkpoint Saved -> Minimal-Impact Patch (Attempt 1..3)
    REMEDIATED --> VERIFIED: Phase 4 - All 5 Oracles Pass
    REMEDIATED --> REMEDIATED: Oracle Fail (Attempt < 3 -> Compact Error Digest -> Targeted Repair)
    REMEDIATED --> PROPOSAL_READY: Attempts Exhausted / Budget Exceeded -> Auto-Rollback to Baseline Checkpoint + Escalation Plan
    VERIFIED --> EVIDENCE_READY: Phase 5 - Immutable HKMA Evidence Bundle & PR Draft
    PROPOSAL_READY --> [*]: Phase 6 - Architect / AppSec Decision on Remediation Plan
    EVIDENCE_READY --> [*]: Phase 6 - Human-in-the-Loop Sign-Off & Merge
```

### Phase 0 — CI CSV Portfolio Intake (Optional Batch Entrypoint)
When an engineer or CI pipeline provides a CSV spreadsheet (e.g., `/foss-batch examples/sample-ci-scan-report.csv` or `node harness/cli.mjs batch-intake --csv <file>`):
- **Flexible Schema Parsing (`csv-intake.mjs`):** Accepts minimal 2-column CSVs (`github_url,cve_id`) as well as rich CI exports with header aliases (`repo_url`/`repository`/`url`, `cve`/`cve_number`/`vulnerability_id`, plus optional `branch`, `app_name`, `scanner`, `severity`, `package_name`, `fixed_version`, `file_path`, `sla_due_date`).
- **Grouping & Isolated Checkout (`repo-manager.mjs`):** Deduplicates and groups CVEs by `github_url`, clones each repo once into `.foss-remediator/workspaces/<repo-slug>/` (or resolves via `--repo-map` for local/air-gapped repos), and creates an isolated remediation branch (`foss-remediate/<run-id>`) without modifying `main`/`master`.
- **Air-Gapped CVE Enrichment:** Resolves each bare `cve_id` against `harness/data/cve-catalog.json` + `vulnerable-symbols.json` (plus optional OSV API lookup when `--online-enrich` is explicitly enabled), then cross-matches against the repo's live `adapter.inventory()` to determine the exact installed package version and manifest path.
- **Portfolio Output:** After processing all repos, writes `.foss-remediator/portfolio/<run-id>/portfolio-report.csv` and `PORTFOLIO_SUMMARY.md` with per-row disposition (`REMEDIATED`, `VEX_NOT_AFFECTED`, `BLOCKED_NEEDS_REVIEW`, `FAILED`), tier, branch, and evidence path.

### Phase Details & Hard Gates

1. **Phase 1 — Source Map Indexing, Ingest, Reachability & SemVer/EOL Track Classification (`IDLE -> TRIAGED`):**
   - Auto-detect language ecosystem via `adapter-loader`.
   - **Build Compact Repository Source Map (`repo-map.mjs` → `.foss-remediator/repo-map.json`):** Deterministically index file roles (`controller`/`route`, `service`, `repository`, `config`, `test`, `manifest`), imports, class/function symbol line ranges, HTTP/CLI entry points, FOSS call sites, and test-to-source mappings **outside the LLM**. All downstream agents (`@foss-triage`, `@foss-test-architect`, `@foss-remediator`) query compact dependency slices via `foss-repo-map` (`build` / `slice` / `coverage-map`) with strict token budgets instead of bulk-reading files into the context window.
   - Ingest SCA/CSV/SBOM findings and enrich from `harness/data/cve-catalog.json` + `eol-lifecycle.json` + `vulnerable-symbols.json` (including `latestSameMajorVersion`, `latestOverallVersion`, `fixedVersions[]`, `eolDate`, `breakingChanges`, `eolStatus`, `recommendedAlternatives[]`).
   - Enrich with priority score (`KEV` + `EPSS` + `CVSS`).
   - Run ecosystem `reachability` analyzer: inspect declared/transitive graph (`mvnw dependency:tree` in `java-maven` when available), source imports, symbol call sites, and reflection/config sinks. **Fail-safe conservatism:** if a CVE has no known vulnerable symbol mapping and the package is referenced or transitively required, classify conservatively as `POTENTIALLY_REACHABLE` (never `UNREACHABLE`).
   - **Deterministic SemVer & EOL-Safe Track Routing (Minor-First + ≥ 3-Month EOL Policy):**
     0. **EOL Horizon Filter (`minEolMonths = 3` / 90 days):** Cross-check every candidate fixed version against `harness/data/eol-lifecycle.json` (plus optional `endoflife.date` sync). Any candidate whose `eolDate` is < 90 days from the run date (e.g., an imminent-EOL release like Spring Boot `4.0.x`) is automatically rejected and logged in `rejectedImminentEol[]`, advancing selection to the next safe version with ≥ 3 months remaining OSS support.
     1. If vulnerable symbol is proven `UNREACHABLE` → **Track A (Tier 0 — `OPENVEX_NOT_AFFECTED`)**: fast-exit to OpenVEX generation + Evidence Bundle (0 edits).
     2. Else if package has 0 references anywhere and no transitive dependents → **Track B (Tier 1 — `DEAD_DEPENDENCY_REMOVAL`)**: route to Phase 2 baseline lock + safe removal.
     3. Else if an EOL-safe (`>= 3 months`) fixed version exists on the **same major version line** (`major(fixed) === major(installed)`) → **Track C (Tier 2 — `MINOR_OR_PATCH_UPGRADE`)**: **always preferred first** (select latest safe minor/patch in same major line, e.g., `1.9 -> 1.12.0`).
     4. Else if an EOL-safe (`>= 3 months`) fixed version exists ONLY on a **higher major version line** (`major(fixed) > major(installed)`) → **Track D (Tier 3 — `MAJOR_UPGRADE_DEEP_DIVE`)**: enters mandatory **Phase 1.5 (`IMPACT_ASSESSED`)** before editing!
     5. Else (**no EOL-safe fixed version exists even on the latest published version** — EOL/unpatched) → **Track E (Tier 4 — `NO_FIX_REMEDIATION_PLAN`)**: enters **Deep No-Fix Analysis** producing `REMEDIATION_PLAN_PROPOSAL.md` + `remediation-plan.json` and stops cleanly at `PROPOSAL_READY` for Architect/AppSec sign-off (0 unauthorized code changes).

1.5. **Phase 1.5 — Deep Coverage/Impact Audit (Track D Major Upgrades) OR Deep No-Fix Analysis (Track E):**
   - **For Track D (`MAJOR_UPGRADE_DEEP_DIVE` → `IMPACT_ASSESSED`):**
     - `impact-analyzer.mjs` (invoked via `foss-impact` tool) uses the dependency-ranked `repo-map.json` to inspect every call site of the vulnerable library, checks existing test files covering those classes/endpoints, computes a **Target Call-Site Test Coverage Gap Score**, runs a **Transitive / Co-Consumer Conflict Check** (detecting diamond conflicts with other frameworks/starters like Spring Boot BOM or Jackson), ingests known breaking API/behavior diffs (from `cve-catalog.json` plus optional `japicmp`/`revapi`/`tsc` API-diff reports), and generates `.foss-remediator/evidence/<cve-id>/COVERAGE_IMPACT_AND_TEST_PROPOSAL.md` containing a concrete checklist of **supplemented test cases** (happy paths, edge cases, error paths, serialization/deserialization invariants, DB side effects, and CVE exploit PoC) required to guarantee zero breakage.
     - **Hard Gate (`GR-007`):** Major-version manifest edits remain blocked until `IMPACT_ASSESSED` is recorded AND the supplemented characterization tests pass and are sealed in `BASELINE_LOCKED`.
   - **For Track E (`NO_FIX_REMEDIATION_PLAN` → `PROPOSAL_READY`):**
     - `impact-analyzer.mjs` traces call sites, input exposure, blast radius, and existing test coverage, then generates `.foss-remediator/evidence/<cve-id>/REMEDIATION_PLAN_PROPOSAL.md` and `remediation-plan.json` evaluating **five** ranked enterprise banking options: (1) Inline code mitigation / strict validation, (2) Compensating runtime/network/WAF/mTLS controls, (3) Minimal-impact replacement with an approved bank alternative behind a local micro-seam wrapper, (4) Internal Nexus/Artifactory backport or commercial sealed backport artifact (for change-freeze windows), and (5) Time-bound HKMA C-RAF risk acceptance — with a clear **Recommended Plan** and explicit HITL approval gate.
     - **Hard Gate (`GR-008`):** Manifest and production source edits are **blocked** for `NO_FIX_REMEDIATION_PLAN` CVEs unless an explicit human approval token is recorded in `state.json`.

2. **Phase 2 — Behavior Lock (`TRIAGED -> BASELINE_LOCKED`):**
   - Identify external boundary endpoints/flows exercising the vulnerable dependency.
   - Author black-box characterization tests + a safe CVE exploit regression test. **Our call (Golden Master execution architecture):** `harness/lib/golden-master.mjs` operates as a deterministic scrubber, canonicalizer, SHA-256 hasher, and diff oracle over standardized capture files (`.foss-remediator/golden-master/baseline.json` vs `candidate.json`), plus optional live HTTP replay mode. For `java-maven`, `adapter.characterize()` executes in-process Spring Boot `MockMvc` boundary tests via `mvnw test` (booting the real Spring context + fresh H2 DB per run and emitting response artifacts for `golden-master.mjs`), eliminating flaky Windows port/daemon cleanup while keeping 100% black-box HTTP parity.
   - Run baseline characterization suite via the deterministic harness; record SHA-256 hashes of baseline test files and Golden Master snapshots into `state.json`.
   - **Hard Gate:** Manifest edits remain **blocked** for Tiers 1–4 until baseline passes and snapshot hashes are sealed.

3. **Phase 3 — Checkpoint-Backed Minimal-Impact Remediation (`BASELINE_LOCKED -> REMEDIATED`):**
   - **Rollback Checkpoint (DepUpgrade Pattern):** Before touching any manifest or production file, the harness records a rollback snapshot/checkpoint (`checkpoint/baseline-<cve-id>`) and initializes `repairAttempt = 1` (`maxRepairAttempts = 3`).
   - **Hybrid Deterministic + Agentic Execution *(Our Call)*:** `adapter.remediate(repoDir, plan)` executes deterministic **manifest-only** operations (Tier 1 removal/exclusion, Tier 2 minor/patch bump) and supports optional deterministic migration recipes (e.g., OpenRewrite in `java-maven`). Tier 3 surgical call-site patches and Tier 4 approved micro-seam wrappers are performed by the `@foss-remediator` OpenCode agent (and replayed deterministically from `remediation-reference/` in `run-java-demo.mjs`).
   - **Hard Gate:** Guardrail plugin enforces Test-Integrity Lock (`GR-002`), per-CVE Blast-Radius Budget (`GR-005`: default max 5 non-test files, max 150 net changed lines), and Imminent-EOL Target Block (`GR-009`).

4. **Phase 4 — Multi-Oracle Verification & Bounded Self-Healing Loop (`REMEDIATED -> VERIFIED`):**
   - Deterministic harness executes all 5 verification oracles, writing verbose logs to `.foss-remediator/logs/` and returning only **compact structured digests (≤ 80 lines)** to the agent (SWE-agent ACI discipline):
     1. **Build & Existing Tests:** Clean compile + existing test suite passes (no skip flags allowed).
     2. **Characterization / Golden Master Parity:** 0 unexpected diffs against sealed baseline snapshots.
     3. **CVE Exploit Regression Proof:** Safe exploit PoC test proves the attack vector is now blocked.
     4. **Post-Fix Dependency / SCA Rescan & Transitive Conflict Check *(Our Call)*:** Re-runs `adapter.inventory()` (preferring `mvnw dependency:tree` in `java-maven` with static `pom.xml` fallback if offline cache is absent), checks for diamond/co-consumer conflicts, and runs ecosystem-aware version-range comparison in `sca-normalizer.mjs` against all advisories in the local feed (plus optional local Trivy/OSV CLI if installed) to prove the targeted CVE is absent or `>= fixedVersion` (or covered by valid OpenVEX) and no known feed CVE was introduced.
     5. **Blast-Radius Audit:** Supports both scoped `git diff -- <target-dir>` AND a baseline-snapshot file diff fallback for non-git temp workspaces; enforces non-test file/line caps and zero edits to sealed baseline files.
   - **Bounded Retry & Auto-Rollback:** If any oracle fails and `repairAttempt < 3`, the compact failure digest is fed back to `@foss-remediator` for a targeted fix. If attempt 3 still fails or the blast-radius budget is exceeded, the harness **automatically rolls back to the baseline checkpoint** and escalates the CVE cleanly to `PROPOSAL_READY` (`ESCALATED_REMEDIATION_PLAN`) with exact failure diagnostics attached.

5. **Phase 5 — Compliance Evidence Bundle (`VERIFIED -> EVIDENCE_READY`):**
   - Generate `.foss-remediator/evidence/<cve-id>/` (plus a rolled-up `.foss-remediator/evidence/SESSION_SUMMARY.md` for multi-CVE sessions):
     - `bundle.json` (machine-readable ledger: SBOM pre/post summary, CVE triage, OpenVEX files, oracle outputs, git diff stats, SHA-256 checksums)
     - `SUMMARY.md` (executive HKMA TM-G-1 / C-RAF audit summary)
     - `PR_DESCRIPTION.md` (ready-to-paste Pull Request template with explicit HITL reviewer checklist)
     - `vex/*.openvex.json` (OpenVEX v0.2.0 documents for Tier 0 findings)

6. **Phase 6 — Human-in-the-Loop Approval:**
   - OpenCode stops and presents the evidence bundle + diff summary. A senior engineer / AppSec reviewer approves and merges via standard bank CAB/PR gates.

---

## 7. OpenCode Guardrail Plugin Architecture (Shared Policy Engine)

A key architectural decision: implement the core policy evaluation rules as a **pure, zero-dependency module (`harness/lib/policy-engine.mjs`)** imported by BOTH:
1. `.opencode/plugins/foss-guardrail.ts` (live runtime interception inside OpenCode's `tool.execute.before` and `tool.execute.after` hooks), AND
2. `harness/tests/policy-engine.test.mjs` (unit-tested deterministically with `node --test` without needing the OpenCode binary installed on this machine).

### Deployment Topology & Fail-Closed Semantics *(Our Call)*
- **Dual Topology:** Supports both **hub mode** (running OpenCode in `foss-remediator/` against target subdirectories or external repos) and **repo-local mode** (copying `.opencode/` directly into a target bank repo). `foss-guardrail.ts` resolves the target's `.foss-remediator/state.json` by walking upward from the intercepted file path.
- **Session-Scoped Fail-Closed:** `GR-003` (destructive/test-skip commands) and `GR-004` (secrets/keystores) are **always active globally**. `GR-001` (manifest lock), `GR-002` (test-integrity lock), and `GR-005` (blast-radius budget) activate **fail-closed** whenever a target directory has an active `.foss-remediator/state.json`, and remain non-intrusive outside active remediation sessions (so normal repo edits or edits to `foss-remediator`'s own `package.json` are never blocked).

### Enforced Guardrail Rules

| Rule ID | Hook | Trigger Condition | Action |
| :--- | :--- | :--- | :--- |
| `GR-001` | `tool.execute.before` | Edit/Write to any ecosystem manifest (`pom.xml`, `build.gradle*`, `package.json`, `requirements*.txt`, `pyproject.toml`, `*.csproj`, `go.mod`) inside an active remediation target while active CVE phase is `< BASELINE_LOCKED` | **BLOCK** with corrective guidance pointing to Phase 2 |
| `GR-002` | `tool.execute.before` | Edit/Write/Delete on any file listed in `state.sealedBaselineFiles` during `BASELINE_LOCKED` or `REMEDIATED` phase | **BLOCK** (Test-Integrity Lock — prevents assertion weakening) |
| `GR-003` | `tool.execute.before` | Bash/shell command containing forbidden bypasses (`-DskipTests`, `-Dmaven.test.skip`, `--no-verify`, `git push --force`, `rm -rf .foss-remediator`) | **BLOCK** immediately |
| `GR-004` | `tool.execute.before` | Read/Edit/Bash targeting secrets or keystores (`.env`, `*.jks`, `*.p12`, `*.pem`, `*.key`, `*credentials*`, `application-prod*`) | **BLOCK** immediately |
| `GR-005` | `tool.execute.after` | After any edit to non-test source files in `REMEDIATED` phase, check cumulative modified non-test file count against `policy.maxNonTestFiles` (default 5) | **WARN / BLOCK** further edits if budget exceeded |
| `GR-006` | `tool.execute.after` | Every tool execution | **AUDIT LOG** append-only JSONL entry to `.foss-remediator/audit-log.jsonl` |
| `GR-007` | `tool.execute.before` | Edit/Write to manifest or production source on a `MAJOR_UPGRADE_DEEP_DIVE` CVE before `impactAssessed === true` and `BASELINE_LOCKED` (with supplemented tests sealed) | **BLOCK** until coverage/impact deep-dive & supplemented tests are complete |
| `GR-008` | `tool.execute.before` | Edit/Write to manifest or production source on a `NO_FIX_REMEDIATION_PLAN` CVE without explicit `humanApprovedPlan === true` | **BLOCK** (must output remediation proposal and wait for Architect/AppSec sign-off) |
| `GR-009` | `tool.execute.before` | Manifest edit or remediation plan targeting a version whose OSS `eolDate` is < `policy.minEolMonths` (default 3 months / 90 days) away | **BLOCK** (imminent-EOL target rejected — must pick a version with ≥ 3+ months remaining support) |

---

## 8. Ecosystem Adapter Contract (`adapters/schema/adapter.schema.json`)

Every language adapter consists of:
- `adapter.json`: Declarative metadata (ecosystem ID, manifest file globs, test file globs, source file globs, default build/test commands, reflection/dynamic-risk patterns).
- `adapter.mjs`: Exports 6 standard async functions:
  - `detect(repoDir)` -> `{ matched: boolean, confidence: number, buildTool: string, manifests: string[] }`
  - `inventory(repoDir)` -> `{ format: 'cyclonedx-1.5', components: [{ purl, group, name, version, scope, direct }] }`
  - `reachability(repoDir, finding)` -> `{ status: 'REACHABLE' | 'UNREACHABLE' | 'POTENTIALLY_REACHABLE', confidence, evidence: [{ file, line, snippet, kind }] }`
  - `characterize(repoDir, options)` -> `{ passed: boolean, scenariosRun, snapshotsHash, details }`
  - `remediate(repoDir, plan)` -> `{ applied: boolean, tier, changedFiles, summary }`
  - `verify(repoDir, options)` -> `{ compiled: boolean, testsPassed: boolean, exploitBlocked: boolean, output }`
- `SKILL-SUPPLEMENT.md`: Ecosystem-specific best practices loaded dynamically by OpenCode when working in that language.

### Adapter Scope Delivered
- **`java-maven` (Full Runnable):** Parses `pom.xml` (and effective dependencies when Maven is available), scans Java sources + Spring configs (`application.yml`/`.properties`/XML) for package/symbol/reflection reachability, runs `./mvnw` (or `mvnw.cmd` on Windows) for compilation, characterization tests, exploit regression tests, and post-fix dependency verification.
- **`node-npm`, `python-pip`, `dotnet-nuget` (Blueprint + Runnable Static Analysis):** Full `detect`, manifest `inventory` (`package.json`/`package-lock.json`, `requirements.txt`/`pyproject.toml`, `*.csproj`), static import/symbol `reachability`, `adapter.json` rules, and `SKILL-SUPPLEMENT.md` playbooks ready for squads to plug into their local test runners.

---

## 9. End-to-End Java Spring Boot Reference Example

### Application: `examples/java-springboot-remittance`
A realistic Hong Kong banking naive-MVC Spring Boot 3.2.5 (Java 17) service using `application.properties`: **HK Cross-Border Remittance & FX Fee Service**.
- **Runtime Compatibility Note *(Our Call)*:** Using `application.properties` (instead of `application.yml`) ensures Spring Boot 3.2.5 does not invoke `YamlPropertySourceLoader` at startup, allowing both the vulnerable baseline (`snakeyaml:1.33`) and the remediated state (`snakeyaml:2.2`) to compile and boot cleanly on stock JDK 17.
- **Naive-MVC Characteristics:** Fat `RemittanceController`, direct Spring Data JPA H2 repository access, direct calls to FOSS libraries inside services without Hexagonal ports/adapters, and **only 1 pre-existing smoke test** (`contextLoads()`).
- **HTTP Endpoints:**
  - `POST /api/v1/remittances/quote` — Calculates HKD→USD/CNY/GBP remittance fee & net amount using YAML FX rule config (`FxRuleService` → SnakeYAML) and generates customer preview message (`NotificationService` → Commons Text).
  - `POST /api/v1/remittances` — Persists a remittance order to H2 DB and renders confirmation notification.
  - `GET /api/v1/remittances/{refId}` — Fetches persisted remittance details + human-readable attachment size (`AttachmentService` → Commons IO `FileUtils.byteCountToDisplaySize`).
  - `POST /api/v1/fx-rules/parse` — Parses an FX tier rule YAML snippet (`FxRuleService` → SnakeYAML).

### Five Real-World CVE Scenarios Demonstrated (Covering All 5 Tracks A–E)

| Track | CVE | Dependency (Installed → Strategy) | CVSS / KEV / EPSS | Reachability Result | Minimal-Impact Execution |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Track C (Minor First)** | **CVE-2022-42889** | `org.apache.commons:commons-text` `1.9` → `1.12.0` *(same major `1.x`)* | 9.8 / Text4Shell | **REACHABLE** (`NotificationService.java` uses `StringSubstitutor.createInterpolator()`) | **Try latest minor first:** Lock notification Golden Master + add offline loopback `${url:...}` canary test → bump `1.9` → `1.12.0` (non-breaking minor line) → verify zero diff & canary blocked. |
| **Track D (Major Deep-Dive)** | **CVE-2022-1471** | `org.yaml:snakeyaml` `1.33` → `2.2` *(major jump `1.x → 2.x`)* | 9.8 / High EPSS | **REACHABLE** (`FxRuleService.java` calls `new Yaml(new Constructor(FxRuleConfig.class)).load(...)`) | **Deep-dive coverage & impact first:** Detect 0% unit coverage on `FxRuleService`, map `Constructor(Class)` breaking change, output `COVERAGE_IMPACT_AND_TEST_PROPOSAL.md`, implement & seal supplemented characterization + gadget-rejection tests → bump to `2.2` + surgical 4-line `LoaderOptions`/`SafeConstructor` patch. Zero MVC refactoring. |
| **Track A (Unreachable → VEX)** | **CVE-2021-29425** | `commons-io:commons-io` `2.6` *(kept as-is)* | 5.3 / Medium | **UNREACHABLE** (`AttachmentService.java` calls only `FileUtils.byteCountToDisplaySize`; `FilenameUtils.normalize` has 0 call sites) | Emit OpenVEX v0.2.0 (`vulnerable_code_not_in_execute_path`) with static call-site evidence. **0 lines changed.** |
| **Track B (Dead Removal)** | **CVE-2015-7501** | `commons-collections:commons-collections` `3.2.1` → *Removed* | 9.8 / KEV | **DEAD DEPENDENCY** (0 imports/references in `src/` and no transitive dependents) | Lock Golden Master baseline → remove unused `<dependency>` block from `pom.xml`, verified by clean compile + Golden Master tests. |
| **Track E (No Fix → Proposal)** | **CVE-2014-3577** | `commons-httpclient:commons-httpclient` `3.1` *(latest version is `3.1`, EOL, no fix)* | 5.8 / Medium | **REACHABLE** (`LegacyRateFeedClient.java` invokes legacy `HttpClient` SSL socket behavior) | **No upstream fix even at latest version:** Deep-dive attack surface & call-site coverage, generate `REMEDIATION_PLAN_PROPOSAL.md` + `remediation-plan.json` recommending replacement with JDK 17 built-in `java.net.http.HttpClient` behind a 20-line local wrapper (or short-term egress proxy/mTLS compensating control), and pause cleanly at `PROPOSAL_READY` for Architect sign-off. |

### Reproducible Verification Strategy
- The repository keeps `examples/java-springboot-remittance/` in its **vulnerable naive-MVC baseline** and includes **`examples/sample-ci-scan-report.csv`** (mapping the app's GitHub URL to all 5 CVEs across Tracks A–E) so engineers can immediately run `/foss-batch examples/sample-ci-scan-report.csv` or `/foss-run` hands-on.
- `harness/run-java-demo.mjs` ingests `examples/sample-ci-scan-report.csv` (using `--repo-map` to point the GitHub URL to an isolated temp copy of the Java example), executes the full Phase 0 → Phase 5 workflow programmatically (CSV Intake & Enrichment → Reachability & SemVer Track Classification → Track A OpenVEX → Track E No-Fix Proposal & `GR-008` Guardrail Test → Track D Coverage/Impact Deep-Dive & `GR-007` Guardrail Test → Supplemented Characterization Lock & Baseline Run → Track B Dead Removal & Track C Minor-First Bump & Track D Bounded Major Patch → Maven Build/Test/Exploit Verification → Blast-Radius Check → Per-CVE Evidence Bundles + Portfolio CSV Report), and verifies every gate passes end-to-end with real JDK 17 + Maven Wrapper execution!

---

## 10. Decisions Left to the Builder

The following implementation details are left to the builder's discretion within the constraints above:
- Exact JSON schemas for internal `.foss-remediator/state.json` and `audit-log.jsonl` fields (must include timestamps, phase, actor/agent, tool, decision, and SHA-256 hashes).
- Exact Maven Wrapper bootstrap version (use official Apache Maven 3.9.x wrapper compatible with JDK 17).
- Exact TypeScript build/typecheck configuration (`tsconfig.json`) for `.opencode/plugins/` and `.opencode/tools/` so we can verify TypeScript compilation cleanly alongside `node --test`.
- Exact formatting and Mermaid diagrams in `docs/workflow/remediation-workflow.md` and `README.md`.
