# End-to-End Operational Workflow (SOP)

This guide walks developers, architects, QA leads, and AppSec reviewers step-by-step through the auditable, **HKMA-aligned (SPM TM-G-1 & TM-C-1 / C-RAF)** FOSS remediation workflow. Every step works identically across **Java, React/Node, Python, Go, Rust, .NET, Ruby, PHP, or custom ecosystems** using either **OpenCode v2** or the **standalone portable Skill CLI**.

---

## 1. End-to-End Workflow Diagram

```mermaid
flowchart TD
    PREP["Phase 0A: Restricted Environment Preparation<br/>/foss-preflight (cli.mjs preflight)<br/>Verify runtime, proxy/CA, warm caches & baseline test"] --> P0
    P0["Phase 0B: CI CSV / SCA Intake<br/>/foss-batch report.csv<br/>Group CVEs by repo, isolate branch"] --> P1
    P1["Phase 1: Source Map, Reachability & 5-Track Triage<br/>/foss-triage (repo-map <=1,500 tokens)<br/>SemVer Minor-First + >=3m EOL (GR-009)"]

    P1 -->|"Track A: Unreachable"| TA["OpenVEX v0.2.0 not_affected<br/>(0 code edits)"]
    P1 -->|"Track E: No Fix / EOL"| TE["Phase 1.5: 5-Option Proposal + Seam Tests<br/>Pause cleanly at PROPOSAL_READY (GR-008)"]
    P1 -->|"Track D: Major Jump"| P15["Phase 1.5: Coverage & Impact Deep-Dive<br/>+ 6-Dimension Confidence Test Gen (GR-007)"]
    P1 -->|"Track B Dead / Track C Minor"| P2

    P15 --> P2["Phase 2: Baseline Behavior Lock<br/>/foss-gen-tests + /foss-characterize<br/>Run on unmodified baseline & Seal (GR-001 / GR-002)"]
    P2 --> P3["Phase 3: Checkpointed Minimal-Impact Patch<br/>/foss-remediate<br/>Budget: <=5 non-test files, <=150 lines (GR-005)"]
    P3 --> P4["Phase 4: 4 Deterministic Verification Oracles<br/>/foss-verify<br/>Build/Tests, Golden Master=0, Exploit/Removal, Rescan"]
    P4 -->|"Fail & Attempt < 3"| P3
    P4 -->|"Attempt 3 Exhausted"| RB["Auto-Rollback to Checkpoint<br/>Escalate to Track E Proposal"]
    P4 -->|"All Oracles Pass"| P5["Phase 5: Compliance Evidence & Human Review Report<br/>bundle.json, SUMMARY.md, HUMAN_REVIEW_REPORT.md"]
    TA --> P5
    TE --> P5
    RB --> P5
    P5 --> P6["Phase 6: Independent Review Brief & HITL Sign-Off<br/>/foss-review-brief (read-only 3-lens audit)<br/>60-sec EXECUTIVE_REVIEW_BRIEF + PR / CAB Sign-Off"]
```

---

## 2. Step-by-Step User Playbook

### Phase 0A — Restricted Environment Preparation & Pre-Flight Check
Before launching remediation in a restricted or corporate workstation environment, ensure your application runtime is installed and libraries can be fetched via permitted internet, corporate proxy, or internal Nexus/Artifactory mirrors:

- **In OpenCode / VS Code Copilot:** `/foss-preflight` (calls `foss_audit` `action: "preflight"`) and `foss_audit` (`action: "sdlc-context"`)
- **Standalone Skill CLI:**
  ```bash
  node ~/.agents/skills/foss-remediator/scripts/cli.mjs preflight --target /path/to/target-repo
  node ~/.agents/skills/foss-remediator/scripts/cli.mjs sdlc-context --target /path/to/target-repo [--fetch-confluence]
  ```
- **SDLC & Internal Confluence Alignment (`Agent.md` / `AGENTS.md`):**
  - Automatically discovers `Agent.md`, `AGENTS.md`, `.opencode/AGENTS.md`, `.github/copilot-instructions.md`, and `CLAUDE.md` in the target repo (plus optional `--agent-md` / `FOSS_AGENT_MD`).
  - Extracts SDLC directives and internal **Confluence** URLs, fetching Confluence pages via `CONFLUENCE_PAT` / `CONFLUENCE_USER`+`CONFLUENCE_API_TOKEN` (REST API), an installed Confluence MCP server, or offline `CONFLUENCE_CACHE_DIR` / `--confluence-map` so branch naming, Jira/CAB tickets, and merge gates align with bank SDLC processes and appear in `HUMAN_REVIEW_REPORT.md`.
- **Checklist Before Phase 1:**
  1. Confirm the detected runtime (`java`/`JAVA_HOME`, `node`/`npm`, `python`/`.venv`, `go`, `cargo`, `dotnet`) shows **`PASS`** in `.foss-remediator/ENV_PREPARATION_GUIDE.md`.
  2. Configure corporate TLS Root CA certificates (`NODE_EXTRA_CA_CERTS`, `PIP_CERT`, `SSL_CERT_FILE`, or JDK `cacerts`) and internal mirrors (`~/.m2/settings.xml`, `.npmrc`, `pip.conf`) if operating behind a corporate proxy.
  3. Pre-warm baseline dependencies and verify the untouched repo passes its existing smoke tests (`mvnw dependency:go-offline test`, `npm install && npm test`, or `python -m venv .venv && pip install -r requirements.txt && pytest`).
  4. See [docs/INSTALLATION.md — Environment Preparation Phase](../INSTALLATION.md#environment-preparation-phase-restricted-workstations--corporate-sandboxes) for full copy-paste commands.

### Phase 0B — Enterprise Portfolio CSV Intake & Divide-and-Conquer Parallel Execution
Prepare your CI SAST/SCA CSV export with at least `github_url, cve_id` (plus optional `app_name`, `severity`, `component`, `sla_due_date`, and `sonatype_iq_report` — see [`examples/sample-enterprise-portfolio.csv`](../../examples/sample-enterprise-portfolio.csv)):

```csv
github_url,cve_id,app_name,severity,component,sla_due_date,sonatype_iq_report
https://github.internal/payments/hk-remittance-service,CVE-2022-1471,hk-remittance-service,CRITICAL,org.yaml:snakeyaml,2026-12-20,https://iq.internal/ui/links/application/hk-remittance-service/report/abc123
https://github.internal/digital-channels/hk-remittance-portal,CVE-2021-23337,hk-remittance-portal,HIGH,lodash,2026-12-28,https://iq.internal/ui/links/application/hk-remittance-portal/report/def456
```

- **Sonatype IQ Report Enrichment (Automatic):** When a `sonatype_iq_report` column is present (UI link, Nexus IQ REST API v2 URL, or local JSON export), the harness automatically queries `/api/v2/applications/{publicId}/reports/{reportId}/raw` + `/policy` **once per unique report**, enriching each CVE with direct vs. transitive dependency info, CWE, CVSS, policy threat levels, waived status, and IQ `next-no-violations` versions (still strictly gated by SemVer minor-first and >= 3-month EOL `GR-009`). Set `SONATYPE_IQ_USER` + `SONATYPE_IQ_PASSWORD` (or `SONATYPE_IQ_TOKEN`) for live querying, or use `SONATYPE_IQ_CACHE_DIR` / `--iq-map` offline. You can also query any report directly via `cli.mjs iq-query --report <url-or-json> [--cve <CVE-ID>]` or `foss_sca` `action: "iq-query"`.

- **Divide & Conquer Parallel Run (Recommended for Full Inventory CSV):**
  - **In OpenCode / VS Code Copilot:** `/foss-portfolio path/to/enterprise-inventory.csv` (calls `foss_sca` `action: "portfolio-run"`, `concurrency: 4`)
  - **Standalone Skill CLI:**
    ```bash
    node ~/.agents/skills/foss-remediator/scripts/cli.mjs portfolio-run \
      --csv path/to/enterprise-inventory.csv \
      --out-dir .foss-remediator/portfolio \
      --concurrency 4
    ```
  - **What It Produces:** Runs each application in parallel inside an isolated workspace, applies safe Quick Wins upfront, deep-dives Scrutiny items, emits per-app `HUMAN_REVIEW_REPORT.md` + linked per-CVE `DEEP_DIVE.md`, and aggregates everything into **`EXECUTIVE_PORTFOLIO_SUMMARY.md`** (remaining items categorized by criticality `CRITICAL` / `HIGH` / `MEDIUM` / `LOW`, multi-run burn-down trend in `portfolio-history.jsonl` + Mermaid chart, and priority action queue).
  - **Re-Aggregating External / Subagent Workspaces:** Run `cli.mjs portfolio-aggregate --repos app1,app2,app3 --out-dir .foss-remediator/portfolio` (or `foss_sca` `action: "portfolio-aggregate"`) anytime to refresh the executive summary and append the next trend point.
- **Intake Only (Manual per-repo follow-up):** `/foss-batch path/to/ci-scan-report.csv` or `cli.mjs batch-intake --csv path/to/ci-scan-report.csv`.

---

### Phase 1 — Source Map Indexing, Reachability & 5-Track Routing
- **In OpenCode:** `/foss-triage .` *(or run the full workflow via `/foss-run .`)*
- **Standalone Skill CLI:**
  ```bash
  node ~/.agents/skills/foss-remediator/scripts/cli.mjs triage \
    --target . \
    --csv path/to/ci-scan-report.csv \
    --min-eol-months 3
  ```
- **What Happens Automatically:**
  1. Detects the ecosystem from `adapters/registry.json` (or `.foss-remediator/ecosystem.json`).
  2. Builds `.foss-remediator/repo-map.json` (routes/endpoints, imports, centrality ranking, existing test coverage).
  3. Runs comment-stripped static reachability analysis and checks every candidate fix against the **>= 3-month (`90`-day) OSS EOL horizon (`GR-009`)**.
  4. Routes every CVE into one of **5 deterministic tracks**:

| Track | Meaning | Next Step |
| :--- | :--- | :--- |
| **Track A (`OPENVEX_NOT_AFFECTED`)** | Vulnerable symbol has 0 reachable call paths | Emit OpenVEX v0.2.0 (`foss_vex` / `cli.mjs vex`) → skip to Phase 5 (**0 code edits**). |
| **Track B (`DEAD_DEPENDENCY_REMOVAL`)** | 0 imports & 0 transitive dependents | Proceed to Phase 2 (seal smoke test) → remove dependency. |
| **Track C (`MINOR_OR_PATCH_UPGRADE`)** | EOL-safe same-major fix exists (**tried first**) | Proceed to Phase 2 (seal baseline + exploit check) → minor bump. |
| **Track D (`MAJOR_UPGRADE_DEEP_DIVE`)** | Only EOL-safe fix is a major jump | **Must run Phase 1.5** (`GR-007`) before any edit. |
| **Track E (`NO_FIX_REMEDIATION_PLAN`)** | No upstream fix / all fixes `< 3m` EOL | **Must run Phase 1.5** → pause at `PROPOSAL_READY` (`GR-008`) for Architect/AppSec sign-off. |

---

### Phase 1.5 — Impact Deep-Dive & Confidence Test Generation (Tracks D & E)
- **In OpenCode:**
  - `foss_impact` (generates `COVERAGE_IMPACT_AND_TEST_PROPOSAL.md` for Track D or 5-option `REMEDIATION_PLAN_PROPOSAL.md` for Track E)
  - `/foss-gen-tests . <CVE-ID>` (runs `foss_test_gen` `plan` → `scaffold` → `confidence`)
- **Standalone Skill CLI:**
  ```bash
  node ~/.agents/skills/foss-remediator/scripts/cli.mjs impact --target . --cve CVE-2022-1471
  node ~/.agents/skills/foss-remediator/scripts/cli.mjs gen-tests --target . --cve CVE-2022-1471 --write-scaffold
  ```
- **What Gets Generated:**
  - Quantitative **Structural Blast Score & Risk Tier**, concrete **Execution Code Paths (`Entry Point -> Hops -> Sink @ file:line`)**, Mermaid call-graph slice, and **FMEA** table.
  - `TEST_GENERATION_PLAN.md` + `test-plan.json` explaining the **6 industry testing principles** (Characterization/Golden Master, Wire-Contract Seams, Risk-Based Testing, Equivalence Partitioning & BVA, Negative Security/Removal Proof, Anti-Tautology `GR-002`) and exact **Confidence Score Calculation**:
    $$\text{Confidence Score (\%)} = \text{round}\left(\frac{\text{Satisfied Required Dimensions}}{\text{Total Required Dimensions}} \times 100\right)$$
  - Runnable native test scaffold (JUnit 5, Vitest/Jest, pytest, Go `testing`, Rust, RSpec, PHPUnit, xUnit, or language-neutral `TEST_SPEC_<CVE>.md`).

---

### Phase 2 — Baseline Characterization Lock (`GR-001` & `GR-002`)
- **In OpenCode:** `/foss-characterize . <CVE-ID>`
- **Standalone Skill CLI:**
  ```bash
  node ~/.agents/skills/foss-remediator/scripts/cli.mjs characterize --target .
  ```
- **Mandatory Gate:**
  1. Refine generated tests so they assert real observable outputs (happy path, blank/error boundaries, wire seams, and gated exploit/removal checks).
  2. Run the full test suite against the **unmodified vulnerable baseline** until 100% green and verify confidence readiness (`>= 80%`).
  3. Seal all baseline test files (`foss_state` `seal-baseline`) and transition to `BASELINE_LOCKED`. From this moment onward, **`GR-002` blocks any modification to sealed tests**.

---

### Phase 3 — Checkpointed Minimal-Impact Remediation (`GR-005` & `GR-009`)
- **In OpenCode:** `/foss-remediate . <CVE-ID>`
- **Standalone Skill CLI:**
  ```bash
  node ~/.agents/skills/foss-remediator/scripts/cli.mjs remediate \
    --target . --action UPDATE_VERSION --pkg <packageKey> --version <targetVersion>
  ```
- **Rules Enforced Automatically:**
  - Saves a clean baseline checkpoint before editing.
  - Applies **only** the manifest bump/removal and minimal local call-site adaptation (zero MVC refactoring).
  - Enforces blast-radius budget (`<= 5` non-test files, `<= 150` net changed lines) and rejects imminent-EOL versions (`< 3` months remaining).
  - **Track E stays untouched (`PROPOSAL_READY`)** unless an Architect/AppSec explicitly records `humanApprovedPlan: true` via `foss_state`.

---

### Phase 4 — 4 Deterministic Verification Oracles
- **In OpenCode:** `/foss-verify . <CVE-ID>`
- **Standalone Skill CLI:**
  ```bash
  node ~/.agents/skills/foss-remediator/scripts/cli.mjs verify --target .
  node ~/.agents/skills/foss-remediator/scripts/cli.mjs rescan --target . --cve <CVE-ID>
  ```
- **All 4 Oracles Must Pass:**
  1. **Clean Build & Regression Tests:** 100% of existing + sealed characterization tests pass (`GR-003` forbids `-DskipTests` / `--no-verify`).
  2. **Behavioral Parity (Golden Master Diff = 0):** Byte-identical normalized responses before and after the change.
  3. **Security / Clean-Removal Proof:** Offline exploit PoC neutralized (`FOSS_VERIFY_EXPLOITS=true`) or removed package absent at runtime (`FOSS_VERIFY_REMOVED=true`).
  4. **Post-Fix SCA Rescan & Blast Radius:** Package cleared above fixed floor (or removed) with zero `GR-002` / `GR-005` violations.
- **Bounded Repair Loop:** If verification fails, at most **3 bounded repair attempts** are permitted before automatic rollback to the Phase 3 checkpoint and escalation to a Track E proposal.

---

### Phase 5 — Compliance Evidence Bundles & Consolidated Human Review Report
- **In OpenCode:** `foss_audit` (`bundle-evidence` per CVE, then `human-review-report`)
- **Standalone Skill CLI:**
  ```bash
  node ~/.agents/skills/foss-remediator/scripts/cli.mjs evidence --target . --cve <CVE-ID> --summary "<concise rationale>"
  node ~/.agents/skills/foss-remediator/scripts/cli.mjs review-report --target . --test-summary "<test oracle summary>"
  ```
- **Artifacts Generated under `.foss-remediator/evidence/` (strict GFM Markdown validated):**
  - `HUMAN_REVIEW_REPORT.md` — Concise, junior-developer-friendly review report putting **Section 1: Quick Wins** (`1A` unused dependencies removed, `1B` safe minor/patch upgrades, `1C` unreachable OpenVEX) upfront and **Section 2: Scrutiny Required** (`2A` major upgrades, `2B` no-fix / EOL paused by `GR-008`) below, with plain-English summaries, quick confidence-formula guide, and direct relative links to every deep-dive file.
  - `<CVE-ID>/DEEP_DIVE.md` — Dedicated per-CVE technical deep-dive (blast radius score, concrete execution code paths, Mermaid call-graph slice, FMEA table, 6 testing principles, `PASS/GAP` confidence dimension breakdown, and traceability matrix).
  - `<CVE-ID>/bundle.json`, `SUMMARY.md`, `PR_DESCRIPTION.md`, `*.openvex.json`, `COVERAGE_IMPACT_AND_TEST_PROPOSAL.md`, `TEST_GENERATION_PLAN.md`, `REMEDIATION_PLAN_PROPOSAL.md`.
  - `.foss-remediator/audit-log.jsonl` — Immutable tool & guardrail audit trail.

---

### Phase 6 — Independent Review Brief & Mandatory Human Sign-Off (HITL)
1. **Run the Independent Read-Only Reviewer:**
   - **In OpenCode:** `/foss-review-brief`
   - Runs `foss-review-summarizer` in a **fresh, read-only context** directly against `git diff`, actual generated test files, and `HUMAN_REVIEW_REPORT.md` to emit a **60-second Executive Review Brief** (verdict, real production diff excluding lockfile churn, skeptical QA/AppSec audit findings, exact decisions required, and top UAT checks).
2. **Human Review & Merge Gates (Never Auto-Pushed or Auto-Merged):**
   - **Application Architect / Tech Lead:** Confirms minimal diff, blast radius, and code-path impact.
   - **QA / Engineering Lead:** Reviews confidence score breakdown, real assertions, and staging UAT checks (live TLS/PKI, timeouts, concurrency).
   - **AppSec / InfoSec:** Approves Track A OpenVEX attestations, verifies Track B–D clearance, and signs off Track E Option 1–5.
   - **Authorizing Track E Execution (Optional):** Once Option 1 (Micro-Seam Replacement) is approved, record `humanApprovedPlan: true` via `foss_state` and run `/foss-remediate . <CVE-ID>` under the exact same sealed seam tests and blast-radius guardrails.

---

## 3. Enforced Guardrail Reference (`GR-001`–`GR-009`)

| Rule | Scope | Deterministic Enforcement (`@hkbank/opencode-foss-guardrail`) |
| :--- | :--- | :--- |
| `GR-001` | Session | Blocks manifest/source edits before `BASELINE_LOCKED` |
| `GR-002` | Session | Test-Integrity Lock — blocks modifying or deleting sealed baseline test files |
| `GR-003` | Global | Blocks `-DskipTests`, `-Dmaven.test.skip`, `--no-verify`, `git push --force`, deleting `.foss-remediator` |
| `GR-004` | Global | Blocks reading/leaking secrets, keystores, and prod configs (`.env`, `*.jks`, `*.p12`, `*.key`, `application-prod*`) |
| `GR-005` | Session | Enforces minimal-impact diff budget (`maxNonTestFiles <= 5`, `maxNetLines <= 150`) |
| `GR-006` | Session | Appends every tool call and guardrail verdict to `.foss-remediator/audit-log.jsonl` |
| `GR-007` | Session | Blocks Track D major-upgrade edits until `impactAssessed` is recorded |
| `GR-008` | Session | Blocks Track E no-fix code edits until `humanApprovedPlan: true` is explicitly recorded |
| `GR-009` | Session | Blocks manifest upgrades targeting release lines with `< 3` months (`90` days) remaining OSS EOL |
