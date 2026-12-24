---
description: Run 1-call composite 5-oracle verification (real build/test, Golden Master parity, exploit proof, SCA rescan, blast-radius/GR-002) and emit the HKMA compliance evidence bundle.
agent: foss-orchestrator
---

Independently verify `$ARGUMENTS` in **1 composite call** (NEVER waste 5-7 sequential LLM turns):
1. Call `foss_audit` with `action: "verify-all"` on the target repo (and optional `cveId`).
   - Executes real native build + test suite + offline exploit/removal proof (zero skip flags, `STOP-003`), diffs Golden Master `baseline.json` vs `candidate.json`, runs read-only post-fix SCA rescan, measures blast radius & sealed baseline hashes (`GR-002`/`GR-005`), and writes `.foss-remediator/evidence/<cve-id>/{bundle.json,SUMMARY.md,PR_DESCRIPTION.md}` (always using GFM Markdown tables in `PR_DESCRIPTION.md` to highlight changes) + `HUMAN_REVIEW_REPORT.md`.
2. For Track D/E or high-risk upgrades, also call `foss_audit` (`action: "ci-gate"`) to verify all 8 CI behavioral-parity gates (`CI-GATE-01`..`CI-GATE-08`).
3. Report exact `allOraclesPassed`, build evidence, any failing gate, and HITL review readiness.
