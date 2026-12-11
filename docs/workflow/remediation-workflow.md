# Standard Operating Procedure: Polyglot Minimal-Impact FOSS Vulnerability Remediation

This SOP defines the auditable, HKMA-aligned (SPM **TM-G-1** and **TM-C-1 / C-RAF**) workflow enforced by the **FOSS Remediator** OpenCode plugin, custom tools, and deterministic harness across all bank programming languages.

---

## 1. End-to-End 6-Phase Workflow

```mermaid
flowchart TD
    P0["Phase 0: CI CSV Portfolio Intake<br/>(/foss-batch report.csv)<br/>Group by github_url, isolate branch"] --> P1
    P1["Phase 1: Source Map, Reachability & SemVer/EOL Triage<br/>(@foss-triage, foss-repo-map <=1500 tokens)<br/>Enforce >= 3-month EOL horizon (GR-009)"]

    P1 -->|Track A: Symbol Unreachable| TA["OpenVEX v0.2.0 not_affected<br/>(0 code edits)"]
    P1 -->|Track E: No Fix / EOL| TE["Deep Analysis -> 5-Option Proposal<br/>Pause at PROPOSAL_READY (GR-008)"]
    P1 -->|Track D: Major Upgrade| P15["Phase 1.5: Coverage & Breaking-API Deep-Dive<br/>COVERAGE_IMPACT_AND_TEST_PROPOSAL.md (GR-007)"]
    P1 -->|Track B Dead / Track C Minor First| P2

    P15 --> P2["Phase 2: Behavior Lock (@foss-test-architect)<br/>Black-Box Golden Master + Exploit PoC<br/>Seal SHA-256 Hashes (GR-001 / GR-002)"]
    P2 --> P3["Phase 3: Checkpointed Minimal-Impact Patch (@foss-remediator)<br/>Save Checkpoint -> Apply Smallest Valid Fix<br/>Blast-Radius Budget: <=5 files, <=150 lines (GR-005)"]
    P3 --> P4["Phase 4: 5 Deterministic Oracles (@foss-verifier)<br/>Compile/Tests, Golden Master Diff=0, Exploit Blocked,<br/>Post-Fix SCA/Transitive Check, Blast Radius"]
    P4 -->|Fail & Attempt < 3| P3
    P4 -->|Attempt 3 Exhausted| RB["Auto-Rollback to Baseline Checkpoint<br/>Escalate to Track E Proposal"]
    P4 -->|All 5 Oracles Pass| P5["Phase 5: HKMA Evidence Bundle & Portfolio CSV<br/>bundle.json, SUMMARY.md, PR_DESCRIPTION.md"]
    TA --> P5
    P5 --> P6["Phase 6: Mandatory Human-in-the-Loop (HITL) PR & CAB Sign-Off"]
    TE --> P6
    RB --> P6
```

---

## 2. SemVer Minor-First & ≥ 3-Month EOL Decision Matrix

| Priority | Track | Trigger Condition | Action | Hard Gate |
| :---: | :--- | :--- | :--- | :--- |
| 1 | **Track A (Tier 0)** | Package used, vulnerable symbol proven unreachable, no reflection sink | Emit OpenVEX v0.2.0 (`vulnerable_code_not_in_execute_path`) | 0 code edits |
| 2 | **Track B (Tier 1)** | 0 source/config references & 0 transitive dependents | Lock baseline → remove unused dependency | `GR-001`, `GR-002` |
| 3 | **Track C (Tier 2 — Try First)** | EOL-safe (`>= 90d`) fix exists on **same major version line** | Lock baseline + exploit PoC → bump minor/patch version | `GR-001`, `GR-002`, `GR-009` |
| 4 | **Track D (Tier 3)** | Only EOL-safe (`>= 90d`) fix requires a **major version jump** | Deep coverage/impact audit → seal supplemented tests → surgical call-site patch | `GR-007`, `GR-005`, `GR-009` |
| 5 | **Track E (Tier 4)** | No upstream fix even on latest version (or all fixes `< 90d` EOL) | Deep 5-option `REMEDIATION_PLAN_PROPOSAL.md` → pause for Architect sign-off | `GR-008` |

---

## 3. Enforced OpenCode Guardrails (`GR-001`–`GR-009`)

| Rule | Scope | Enforcement |
| :--- | :--- | :--- |
| `GR-001` | Session | Blocks manifest edits before `BASELINE_LOCKED` |
| `GR-002` | Session | Test-Integrity Lock — blocks editing or weakening sealed baseline characterization tests/snapshots |
| `GR-003` | Global | Blocks `-DskipTests`, `-Dmaven.test.skip=true`, `--no-verify`, `git push --force`, deleting `.foss-remediator` |
| `GR-004` | Global | Blocks reading/editing secrets, keystores, and prod configs (`.env`, `*.jks`, `*.p12`, `*.key`, `application-prod*`) |
| `GR-005` | Session | Enforces per-CVE blast-radius budget (`maxNonTestFiles <= 5`, `maxNetLines <= 150`) |
| `GR-006` | Session | Appends immutable JSONL audit trail to `.foss-remediator/audit-log.jsonl` |
| `GR-007` | Session | Blocks Track D major-upgrade edits until `COVERAGE_IMPACT_AND_TEST_PROPOSAL.md` is generated and supplemented tests are sealed |
| `GR-008` | Session | Blocks production/manifest edits on Track E `NO_FIX` CVEs until `humanApprovedPlan: true` is explicitly recorded |
| `GR-009` | Session | Blocks manifest upgrades targeting versions whose OSS EOL is `< 3` months (`90` days) away |

---

## 4. HKMA Regulatory Mapping

- **SPM TM-G-1 (Technology Risk & Patch Management):** Every change is bounded, behavior-locked pre- and post-patch, checkpoint-rollback protected, and requires Human-in-the-Loop review.
- **SPM TM-C-1 / C-RAF (Cyber Resilience Assessment Framework):** Standardized CycloneDX 1.5 inventory, KEV/EPSS prioritization, machine-readable OpenVEX v0.2.0 statements, and round-trip `portfolio-report.csv` feed directly into C-RAF compliance reporting.
- **Segregation of Duties (SoD):** Separate least-privilege OpenCode agent roles (`@foss-triage` read-only, `@foss-test-architect` test-only, `@foss-remediator` bounded patcher, `@foss-verifier` read-only oracle runner).
