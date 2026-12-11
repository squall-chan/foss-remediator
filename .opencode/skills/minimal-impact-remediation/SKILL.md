---
name: minimal-impact-remediation
description: Execute minimal-impact dependency upgrades, dead dependency removals, surgical Track D call-site fixes, and bounded checkpointed repairs under strict blast-radius guardrails.
---

# Minimal-Impact Remediation Execution

## Hard Guardrails Enforced by Plugin
- `GR-001`: Manifest edits are blocked until `BASELINE_LOCKED`.
- `GR-002`: Sealed baseline tests and Golden Master snapshots are read-only.
- `GR-005`: Max 5 non-test files and max 150 net changed lines per CVE.
- `GR-007`: Track D major upgrades require `IMPACT_ASSESSED` + sealed supplemented tests first.
- `GR-008`: Track E `NO_FIX` CVEs cannot be edited without `humanApprovedPlan: true`.
- `GR-009`: Target version must have `>= 3` months remaining OSS EOL support.

## Procedure
1. **Create Rollback Checkpoint:** Call `foss-audit` (`action: "checkpoint"`) BEFORE editing any manifest or source file.
2. **Apply the Smallest Valid Change:**
   - **Track B (Dead Removal):** Remove ONLY the unused dependency entry from the manifest. Zero source edits.
   - **Track C (Minor-First):** Update ONLY the version/property in the manifest to the latest EOL-safe same-major version (plus minimal safe API option if required, e.g., map-only `StringSubstitutor`).
   - **Track D (Major Upgrade):** Update manifest to the EOL-safe major version, run compile, and apply ONLY surgical call-site adaptations grounded in compiler errors / `japicmp` diffs / `COVERAGE_IMPACT_AND_TEST_PROPOSAL.md`. Do NOT touch unrelated MVC files or reformat untouched code.
   - **Track E (Only if `humanApprovedPlan === true`):** Wrap the replacement behind a minimal package-local micro-seam helper so caller signatures remain unchanged.
3. **Bounded Self-Healing (Max 3 Attempts):**
   - If Phase 4 fails, inspect ONLY the compact ACI failure digest (`<= 80` lines) and apply a targeted fix (up to 3 attempts total).
   - If attempt 3 fails or blast radius is exceeded, call `foss-audit` (`action: "rollback"`) to restore the clean baseline checkpoint and invoke `foss-impact` with `failureDiagnostics` to escalate cleanly to `PROPOSAL_READY`.
