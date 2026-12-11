---
description: Run Phase 4/5 independent 5-oracle verification and emit the HKMA compliance evidence bundle.
agent: foss-verifier
---

Independently verify `$ARGUMENTS`:
1. Execute build + full test suite + exploit regression check (zero skip flags).
2. Verify 0 Golden Master diffs via `foss-golden-master` (`diff`).
3. Verify post-fix dependency inventory clears the target CVE with no transitive conflicts.
4. Verify blast radius and zero sealed baseline violations via `foss-audit` (`blast-radius`).
5. Emit `.foss-remediator/evidence/<cve-id>/{bundle.json,SUMMARY.md,PR_DESCRIPTION.md}` and report HITL readiness.
