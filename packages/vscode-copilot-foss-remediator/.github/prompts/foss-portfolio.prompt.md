---
description: Run parallel divide-and-conquer FOSS remediation across a multi-application CSV inventory and generate EXECUTIVE_PORTFOLIO_SUMMARY.md with criticality breakdown and trend.
agent: foss-orchestrator
---

Execute adaptive portfolio remediation for the supplied CI inventory CSV following the **Parallel External Search → Multi-Nexus Triage → Adaptive Parallelism** principle:
1. Call MCP tool `foss_sca` with `action: "portfolio-run"` (supply `csvPath`, optional `repoMapPath`, `nexusUrls`, `iqBaseUrl`, `baseBranch: "main"`, `outDir`, and `concurrency: "auto"`):
   - Checks out and builds every repo from the **`main`** branch by default, and maximizes worker concurrency dynamically based on live CPU & memory headroom.
   - Queries reliable external CVE fix sources (**OSV.dev**, **NVD**, **CISA KEV**, **FIRST EPSS**, plus **Sonatype IQ** with 10s auto-failover) **in parallel** and triages concurrently against all available internal/multiple Nexus registries.
   - Runs **all applications in full parallel (`PARALLEL_SINGLE_WAVE`)** when there are no Parent BOM dependencies, and switches to **Adaptive DAG Waves (`ADAPTIVE_DAG_WAVES`)** when Parent POM / imported BOM dependencies exist.
2. Confirm that every application produced:
   - A concise, Quick-Wins-first `.foss-remediator/evidence/HUMAN_REVIEW_REPORT.md` (with Parent BOM cascade & Upstream PR Merge Order notes where applicable)
   - Linked per-CVE `.foss-remediator/evidence/<CVE-ID>/DEEP_DIVE.md` technical reports
3. Present the aggregated `EXECUTIVE_PORTFOLIO_SUMMARY.md` highlights to leadership:
   - Total vulnerabilities scanned vs. cleared vs. remaining open
   - Remaining items categorized by criticality (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`)
   - Adaptive DAG wave table, Corporate Parent BOM escalation rollup, and burn-down trend (`portfolio-history.jsonl`)
   - Clickable links to each application's `HUMAN_REVIEW_REPORT.md` and priority `DEEP_DIVE.md` reports.
