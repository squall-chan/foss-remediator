---
description: Execute a 0-token parallel multi-repo portfolio remediation run from a CI SAST/SCA CSV spreadsheet, escalating ONLY genuine Track D/E or build-failure items.
agent: foss-orchestrator
---

Run Computation-First portfolio remediation on `$ARGUMENTS` (NEVER loop CVEs serially across LLM turns):
1. Call `foss_sca` with `action: "portfolio-run"` on the provided CSV path (passing `--repo-map`, `concurrency: "auto"`, and `verifyBuild: true` — resolves all Track A/B/C Quick Wins deterministically at **0 LLM tokens** while respecting Parent BOM Adaptive DAG Waves and Canary-First Cohort Gating).
2. Inspect the returned `outputs.executiveSummaryPath` (`EXECUTIVE_PORTFOLIO_SUMMARY.md`) and any `escalations` / DLQ items.
3. Dispatch inferential subagents (`@foss-test-architect`, `@foss-remediation-architect`, `@foss-remediator`) **ONLY** for apps that genuinely require Track D major-upgrade tests/migrations, Track E proposals, or unrecovered build failures.
4. Present the executive summary path, cleared vs. remaining counts, and any human HITL approvals required (`GR-007`/`GR-008`).
