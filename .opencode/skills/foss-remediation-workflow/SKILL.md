---
name: foss-remediation-workflow
description: Master polyglot minimal-impact FOSS vulnerability remediation workflow for regulated banking applications. Load at the start of any CVE remediation or CI CSV batch intake.
---

# Polyglot Minimal-Impact FOSS Vulnerability Remediation Workflow

## Governing Principles
1. **Minimal Impact Only — Never Big-Bang Refactor:** Do NOT refactor naive-MVC controllers, services, or models into Hexagonal/DDD inside a security remediation change set. Keep non-test edits strictly within the per-CVE blast-radius budget (`maxNonTestFiles <= 5`, `maxNetLines <= 150`).
2. **Source-Map First (No Context Bloat):** Always call `foss-repo-map` (`build` -> `slice`) BEFORE reading source files. Only read exact line ranges returned in the dependency slice (`<= 1,500` tokens).
3. **SemVer Minor-First + Minimum 3+ Month EOL Horizon:**
   - Reject any candidate target version whose OSS End-of-Life (`eolDate`) is `< 90` days away (Guardrail `GR-009`).
   - Always prefer the latest EOL-safe **minor/patch** version within the same major line first (**Track C**).
   - If a **major version jump** is required (**Track D**), perform a mandatory coverage & breaking-API impact deep-dive and seal supplemented test cases before editing the manifest (`GR-007`).
   - If **no upstream fix exists** even at the latest published version (**Track E**), emit a 5-option `REMEDIATION_PLAN_PROPOSAL.md` and pause at `PROPOSAL_READY` for Architect/AppSec sign-off (`GR-008`).
4. **Behavior Lock Before Mutation:** For Tracks B, C, and D, lock observable behavior with black-box Golden Master / Characterization tests + an offline exploit PoC test (`BASELINE_LOCKED`) BEFORE touching any manifest (`GR-001`). Never edit or weaken sealed baseline tests (`GR-002`).
5. **Bounded Self-Healing + Auto-Rollback:** Create a baseline checkpoint before Phase 3. Allow at most **3 repair attempts** using compact ACI error digests (`<= 80` lines); if still failing, roll back cleanly to the baseline checkpoint and escalate to a Track E proposal.

## 6-Phase State Machine
1. **Phase 0 (Optional Portfolio Intake):** `foss-sca` (`action: "batch-csv"`) ingests CI SAST/SCA CSV (`github_url, cve_id`), groups CVEs per repo, and isolates each repo on `foss-remediate/<run-id>`.
2. **Phase 1 (`IDLE -> TRIAGED`):** `@foss-triage` builds `repo-map.json`, inventories dependencies, checks reachability, applies the ≥ 3-month EOL filter, and routes each CVE to Tracks A–E.
   - *Track A fast-exit:* Emit OpenVEX v0.2.0 (`foss-vex`) -> Evidence Bundle (0 edits).
   - *Track E pause:* Run `foss-impact` -> `REMEDIATION_PLAN_PROPOSAL.md` -> pause at `PROPOSAL_READY`.
   - *Track D mandatory gate:* Run `foss-impact` -> `COVERAGE_IMPACT_AND_TEST_PROPOSAL.md` -> `IMPACT_ASSESSED`.
3. **Phase 2 (`TRIAGED/IMPACT_ASSESSED -> BASELINE_LOCKED`):** `@foss-test-architect` writes black-box characterization tests + supplemented tests (Track D) + safe offline exploit PoC, runs baseline, and seals test/snapshot hashes via `foss-state`.
4. **Phase 3 (`BASELINE_LOCKED -> REMEDIATED`):** `@foss-remediator` saves a checkpoint (`foss-audit`), applies manifest update + minimal surgical call-site patch if needed.
5. **Phase 4 (`REMEDIATED -> VERIFIED`):** `@foss-verifier` runs all 5 deterministic oracles (compile/tests, Golden Master diff = 0, exploit PoC blocked, post-fix SCA/transitive check, blast-radius check).
6. **Phase 5 (`VERIFIED -> EVIDENCE_READY`) & Phase 6 (HITL):** Generate HKMA TM-G-1 / C-RAF evidence bundle (`bundle.json`, `SUMMARY.md`, `PR_DESCRIPTION.md`) and stop for human PR sign-off.
