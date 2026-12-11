---
description: Run the complete end-to-end minimal-impact FOSS remediation workflow on a target repository.
agent: foss-orchestrator
---

Execute the full 6-phase minimal-impact remediation workflow on `$ARGUMENTS`:
1. Delegate Phase 1 to `@foss-triage` (build compact `repo-map.json`, triage CVEs, emit OpenVEX for Track A, deep-dive proposals for Track D/E).
2. For each actionable CVE (Tracks B, C, D), delegate Phase 2 to `@foss-test-architect` to lock Golden Master + exploit PoC baseline (`BASELINE_LOCKED`).
3. Delegate Phase 3 to `@foss-remediator` with a baseline checkpoint and <= 3 bounded repair attempts.
4. Delegate Phase 4/5 to `@foss-verifier` to validate all 5 deterministic oracles and emit HKMA compliance evidence bundles.
5. Stop at Phase 6 and present the diff summary, evidence paths, and HITL approval checklist.
