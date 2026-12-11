---
description: Run Phase 3 checkpointed minimal-impact remediation for a baseline-locked CVE.
agent: foss-remediator
---

Apply minimal-impact remediation for `$ARGUMENTS`:
1. Confirm `BASELINE_LOCKED` (and `impactAssessed: true` for Track D) via `foss-state`.
2. Create a rollback checkpoint via `foss-audit` (`checkpoint`).
3. Apply the smallest manifest/call-site patch matching the CVE's assigned track without refactoring unrelated MVC code.
4. Respect all guardrails (`GR-001`–`GR-009`) and transition to `REMEDIATED`.
