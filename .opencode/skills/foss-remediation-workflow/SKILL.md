---
name: foss-remediation-workflow
description: Master polyglot minimal-impact FOSS vulnerability remediation workflow for regulated banking applications. Load at the start of any CVE remediation or CI CSV batch intake.
---

# Polyglot Minimal-Impact FOSS Vulnerability Remediation Workflow

## Governing Principles
1. **Minimal Impact Only — Never Big-Bang Refactor:** Do NOT refactor naive-MVC controllers, services, or models into Hexagonal/DDD inside a security remediation change set. Keep non-test edits strictly within the per-CVE blast-radius budget (`maxNonTestFiles <= 5`, `maxNetLines <= 150`).
2. **Parallel External Reliable Search → Multi-Nexus Triage → Adaptive Parallelism:**
   - First query reliable external CVE fix sources (**OSV.dev**, **NVD**, **CISA KEV**, **FIRST EPSS**, plus **Sonatype IQ** with dynamic internal URLs and 10s automatic external failover) **in parallel** for efficiency.
   - Triage fixes concurrently against **all available Nexus / Artifactory registries** (supporting multiple internal registries via `--nexus-urls` / `NEXUS_URLS`, conservatively honoring any quarantine).
   - Across portfolios, **run all apps in full parallel when no Parent BOM dependencies exist**, and switch to **Adaptive DAG Waves** when Parent BOM / shared library dependencies exist (Wave 0 Parents + independent apps → Wave 1+ consumers). Inside a Java repo, always process `<parent>` / imported BOMs in Pass 1 before child CVEs.
3. **Source-Map First & 5-Layer Fail-Closed Reachability (No Context Bloat):** Always call `foss_repo_map` (`build` -> `slice`) BEFORE reading source files (`<= 1,500` tokens), and rely on 5-layer fail-closed reachability (non-code assets, cross-file call graph, dynamic/framework guards, native tools, runtime telemetry) so false `UNREACHABLE` verdicts never expose production.
4. **SemVer Minor-First + Minimum 3+ Month EOL Horizon:**
   - Reject any candidate target version whose OSS End-of-Life (`eolDate`) is `< 90` days away (Guardrail `GR-009`).
   - Always prefer the latest EOL-safe **minor/patch** version within the same major line first (**Track C**).
   - If a **major version jump** is required (**Track D**), perform a mandatory coverage & breaking-API impact deep-dive and seal supplemented test cases before editing the manifest (`GR-007`).
   - If **no upstream fix exists** even at the latest published version (**Track E**), emit a 5-option `REMEDIATION_PLAN_PROPOSAL.md` and pause at `PROPOSAL_READY` for Architect/AppSec sign-off (`GR-008`).
4. **Behavior Lock Before Mutation:** For Tracks B, C, and D, lock observable behavior with black-box Golden Master / Characterization tests + an offline exploit PoC test (`BASELINE_LOCKED`) BEFORE touching any manifest (`GR-001`). Never edit or weaken sealed baseline tests (`GR-002`).
5. **Bounded Self-Healing + Auto-Rollback:** Create a baseline checkpoint before Phase 3. Allow at most **3 repair attempts** using compact ACI error digests (`<= 80` lines); if still failing, roll back cleanly to the baseline checkpoint and escalate to a Track E proposal.

## 6-Phase State Machine
1. **Phase 0 (Optional Portfolio Intake):** `foss_sca` (`action: "batch-csv"`) ingests CI SAST/SCA CSV (`github_url, cve_id`), groups CVEs per repo, and isolates each repo on `foss-remediate/<run-id>`.
2. **Phase 1 (`IDLE -> TRIAGED`):** Run `foss_repo_map` (`build`), `foss_sca` (`triage-repo`), and route each CVE to Tracks A–E under SemVer minor-first + ≥ 3-month EOL rules.
   - *Track A fast-exit:* Emit OpenVEX v0.2.0 (`foss_vex`) -> transition `VERIFIED` -> `EVIDENCE_READY` -> `foss_audit` (`bundle-evidence`, 0 edits).
   - *Track E pause:* Run `foss_impact` -> `REMEDIATION_PLAN_PROPOSAL.md` -> pause at `PROPOSAL_READY` (`GR-008`, 0 edits).
   - *Track D mandatory gate:* Run `foss_impact` -> `COVERAGE_IMPACT_AND_TEST_PROPOSAL.md` -> `IMPACT_ASSESSED` (`GR-007`).
3. **Phase 2 (`TRIAGED/IMPACT_ASSESSED -> BASELINE_LOCKED`):** Author black-box characterization tests + supplemented tests (Track D) + safe offline exploit PoC, run baseline tests, capture Golden Master via `foss_golden_master`, and seal test/snapshot hashes via `foss_state` (`seal-baseline` -> `transition` to `BASELINE_LOCKED`).
4. **Phase 3 (`BASELINE_LOCKED -> REMEDIATED`):** Save a checkpoint via `foss_audit` (`checkpoint`), apply manifest update + minimal surgical call-site patch if needed, transition to `REMEDIATED`.
5. **Phase 4 (`REMEDIATED -> VERIFIED`):** Run all 5 deterministic oracles (clean build/tests with exploit verification, `foss_golden_master` `diff`, `foss_sca` `rescan`, `foss_audit` `blast-radius`).
6. **Phase 5 (`VERIFIED -> EVIDENCE_READY`) & Phase 6 (HITL):** Generate HKMA TM-G-1 / C-RAF evidence bundle via `foss_audit` (`bundle-evidence` & `session-summary`) and stop for human PR sign-off.
