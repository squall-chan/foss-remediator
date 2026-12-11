# Polyglot Minimal-Impact FOSS Vulnerability Remediator (for OpenCode)

A banking-grade, polyglot agentic remediation framework, OpenCode guardrail plugin, custom tool suite, and deterministic verification harness engineered to safely remediate FOSS vulnerabilities in low-test legacy applications (such as naive-MVC monoliths) **with minimal impact and zero big-bang refactoring**.

---

## Key Capabilities

- **CI SAST/SCA CSV Portfolio Intake (`/foss-batch`):** Ingests CI spreadsheets containing `(github_url, cve_id)` (plus optional scanner columns), groups CVEs per repository, isolates work on dedicated `foss-remediate/<run-id>` branches, enriches bare CVEs air-gapped, and exports a round-trip `portfolio-report.csv` + `PORTFOLIO_SUMMARY.md`.
- **Context-Efficient Repository Source Map (`foss-repo-map`):** Indexes repository structure, HTTP/CLI entry points, call-graph centrality, and test coverage outside the LLM into `.foss-remediator/repo-map.json` and returns token-bounded dependency slices (`<= 1,500` tokens). Build/test logs are compacted to `<= 80` lines (SWE-agent ACI discipline).
- **SemVer Minor-First & Minimum 3+ Month EOL Horizon:**
  - Always tries the latest EOL-safe **minor/patch** version within the same major line first (**Track C**).
  - Automatically skips imminent-EOL release lines (`< 90` days remaining OSS support, e.g., Spring Boot `4.0.x` near EOL) via `GR-009`.
  - Requires a deep coverage/impact audit + supplemented test proposal before **major version** upgrades (**Track D**, `GR-007`).
  - Produces a 5-option banking remediation plan and pauses for Architect/AppSec sign-off when **no upstream fix exists** (**Track E**, `GR-008`).
- **Assisted Confidence Test Generation (`foss_test_gen` & `/foss-gen-tests`):** Automatically builds a 6-dimension test-case matrix (`TEST_GENERATION_PLAN.md`), emits runnable ecosystem-native test scaffolds (Spring `MockMvc` + offline loopback `HttpServer` wire-contract stubs + post-removal classpath/module absence checks across Java, Node, Python, and .NET), and computes a deterministic **0–100% Upgrade/Removal Confidence Score** before any Track D major upgrade or Track E EOL library removal.
- **Code-Enforced OpenCode Guardrails (`GR-001`–`GR-009`):** Enforced via `.opencode/plugins/foss-guardrail.ts` (native OpenCode v2 `Plugin.define`) — blocking premature manifest edits, test-assertion weakening, test-skipping flags, secret/keystore access, blast-radius overrun, and imminent-EOL targets while writing an immutable JSONL audit log.
- **Polyglot Ecosystem Adapter Architecture:** Ships a full runnable **`java-maven`** adapter plus blueprint adapters for **`node-npm`**, **`python-pip`**, and **`dotnet-nuget`**, all adhering to [`adapters/schema/adapter.schema.json`](adapters/schema/adapter.schema.json).

---

## Repository Structure

```text
foss-remediator/
├── opencode.json                         # OpenCode configuration & plugin wiring
├── .opencode/
│   ├── plugins/foss-guardrail.ts         # Hard policy guardrails (GR-001..GR-009) + audit logger
│   ├── tools/                            # 7 custom tools (state, repo-map, sca, impact, vex, golden-master, audit)
│   ├── skills/                           # 5 universal minimal-impact skills
│   ├── agents/                           # 5 least-privilege SoD agents (orchestrator, triage, test-architect, remediator, verifier)
│   └── commands/                         # 6 slash commands (/foss-batch, /foss-run, /foss-triage, /foss-characterize, /foss-remediate, /foss-verify)
├── harness/
│   ├── cli.mjs                           # Language-agnostic deterministic CLI
│   ├── run-java-demo.mjs                 # End-to-end automated verification runner (CSV -> Maven -> Evidence)
│   ├── data/                             # Air-gapped CVE, EOL lifecycle, and vulnerable-symbol catalogs
│   ├── lib/                              # Core engine (csv-intake, repo-map, sca-normalizer, impact-analyzer, openvex, golden-master, blast-radius, policy-engine)
│   └── tests/                            # Node test suite (node --test)
├── adapters/
│   ├── schema/adapter.schema.json        # Universal 6-hook adapter contract
│   ├── java-maven/                       # Full runnable Java/Maven adapter + SKILL-SUPPLEMENT.md
│   ├── node-npm/                         # Blueprint Node/TypeScript adapter
│   ├── python-pip/                       # Blueprint Python adapter
│   └── dotnet-nuget/                     # Blueprint .NET/NuGet adapter
├── examples/
│   ├── sample-ci-scan-report.csv         # Sample CI SAST/SCA CSV report (5 CVEs covering Tracks A–E)
│   └── java-springboot-remittance/       # Runnable naive-MVC HK banking Spring Boot 3.2.5 example (Java 17)
└── docs/
    ├── research/2026-12-11-foss-remediation-industry-research.md
    ├── superpowers/specs/2026-12-11-foss-remediator-design.md
    └── workflow/remediation-workflow.md
```

---

## Quickstart & Verification

### 1. Run the Polyglot Harness & Guardrail Unit Test Suite
```bash
npm test
```

### 2. Run the End-to-End Java Spring Boot Demo (Real JDK 17 + Maven)
```bash
npm run demo
```
This ingests `examples/sample-ci-scan-report.csv`, clones `examples/java-springboot-remittance/` into an isolated temp workspace, runs real JDK 17 Maven baseline and post-remediation builds, proves all 5 tracks (**A: OpenVEX**, **B: Dead Removal**, **C: Minor-First**, **D: Major Deep-Dive + Supplemented Tests**, **E: No-Fix 5-Option Proposal**), verifies guardrails (`GR-001`–`GR-009`), proves 0 Golden Master diffs and blocked exploits (including an offline loopback Text4Shell canary), and outputs `.foss-remediator/portfolio/java-demo/portfolio-report.csv`.

### 3. Using Directly Inside OpenCode
Open this repository (or copy `.opencode/` + `opencode.json` + `harness/` + `adapters/` into your target bank repository) and invoke:
- `/foss-batch examples/sample-ci-scan-report.csv` — Portfolio CSV intake & multi-repo orchestration
- `/foss-run examples/java-springboot-remittance` — Full 6-phase workflow on one repo
- `/foss-triage <target-dir>` — Phase 1 source map, reachability, SemVer/EOL routing, and OpenVEX
- `/foss-gen-tests <target-dir> <cve-id>` — Generate 6-dimension test matrix, runnable scaffold & confidence score for major upgrades or EOL library removal
- `/foss-characterize <target-dir> <cve-id>` — Phase 2 black-box Golden Master locking
- `/foss-remediate <target-dir> <cve-id>` — Phase 3 checkpointed minimal-impact patch
- `/foss-verify <target-dir> <cve-id>` — Phase 4/5 5-oracle verification & HKMA evidence bundle

---

## Documentation
- **Deep Industry Research Report:** [docs/research/2026-12-11-foss-remediation-industry-research.md](docs/research/2026-12-11-foss-remediation-industry-research.md)
- **Architecture & Design Spec:** [docs/superpowers/specs/2026-12-11-foss-remediator-design.md](docs/superpowers/specs/2026-12-11-foss-remediator-design.md)
- **HKMA-Aligned Workflow SOP:** [docs/workflow/remediation-workflow.md](docs/workflow/remediation-workflow.md)
