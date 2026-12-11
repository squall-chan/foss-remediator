---
description: Ingest a CI SAST/SCA CSV spreadsheet (github_url, cve_id) and orchestrate polyglot minimal-impact remediation across repositories.
agent: foss-orchestrator
---

Run Phase 0 CI CSV portfolio intake on `$ARGUMENTS`:
1. Call `foss-sca` with `action: "batch-csv"` on the provided CSV path (and optional `--repo-map`).
2. For each grouped repository workspace, run Phases 1 through 5 sequentially per CVE using `@foss-triage`, `@foss-test-architect`, `@foss-remediator`, and `@foss-verifier`.
3. Enforce SemVer minor-first, >= 3-month EOL horizon (`GR-009`), Track D deep-dive coverage/impact + supplemented tests (`GR-007`), and Track E 5-option proposals pausing at `PROPOSAL_READY` (`GR-008`).
4. Emit the round-trip `portfolio-report.csv` and `PORTFOLIO_SUMMARY.md` for InfoSec/AppSec review.
