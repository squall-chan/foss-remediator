---
description: Run parallel divide-and-conquer FOSS remediation across a multi-application CSV inventory and generate EXECUTIVE_PORTFOLIO_SUMMARY.md with criticality breakdown and trend.
agent: foss-orchestrator
---

Execute parallel application-level portfolio remediation for the supplied CI inventory CSV:
1. Call MCP tool `foss_sca` with `action: "portfolio-run"` (supply `csvPath`, optional `repoMapPath`, `outDir`, and `concurrency: 4`).
2. Confirm that every application produced:
   - A concise, Quick-Wins-first `.foss-remediator/evidence/HUMAN_REVIEW_REPORT.md`
   - Linked per-CVE `.foss-remediator/evidence/<CVE-ID>/DEEP_DIVE.md` technical reports
3. Present the aggregated `EXECUTIVE_PORTFOLIO_SUMMARY.md` highlights to leadership:
   - Total vulnerabilities scanned vs. cleared vs. remaining open
   - Remaining items categorized by criticality (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`)
   - Burn-down trend across runs (`portfolio-history.jsonl`)
   - Clickable links to each application's `HUMAN_REVIEW_REPORT.md` and priority `DEEP_DIVE.md` reports.
