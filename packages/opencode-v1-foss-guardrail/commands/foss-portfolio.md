---
description: Run divide-and-conquer parallel application-level FOSS remediation from a full-inventory CI CSV and generate the Executive Portfolio Summary with criticality breakdown and burn-down trend.
agent: foss-orchestrator
---

Run portfolio remediation on `$ARGUMENTS` following the **Parallel External Intel → Multi-Nexus Triage → Adaptive Parallelism** principle:
1. First inspect the dependency graph (`cli.mjs portfolio-plan --csv <path> --repo-map <map>`) or call `foss_sca` with `action: "portfolio-run"` (passing `csvPath`, optional `repoMapPath`, `nexusUrls`, `outDir`, and `concurrency`, default `4`):
   - **Parallel External Search & Multi-Nexus Triage:** Queries OSV.dev / NVD / CISA KEV / FIRST EPSS in parallel (deduplicated across apps) and triages concurrently against all available internal/multiple Nexus registries (`--nexus-urls` / `NEXUS_URLS`).
   - **No Parent BOM Dependencies (`PARALLEL_SINGLE_WAVE`):** Runs **all applications in full parallel** immediately in Wave 0.
   - **Parent BOM Dependencies Present (`ADAPTIVE_DAG_WAVES`):** **Wave 0** runs upstream Parent POM / BOM repos **and** unrelated independent apps concurrently; **Wave 1+** runs downstream consumers strictly after their upstream wave completes with live outcome propagation and AIMD concurrency control.
2. Within each isolated workspace, the harness runs Two-Pass Parent/BOM-first remediation:
   - Applies safe **Quick Wins** upfront (Parent/BOM same-major bumps + child subsumption, Track B unused dependency removals, Track C minor/patch upgrades with >= 3-month EOL, Track A OpenVEX attestations).
   - Performs **Scrutiny** deep-dives (Track D major-upgrade impact + 6-dimension confidence test plans, compatibility-blocked child pins bundled with parents, Track E 5-option proposals paused by `GR-008`, corporate parent Platform escalations).
   - Emits per-application concise `HUMAN_REVIEW_REPORT.md` (including Upstream PR Merge Order notices) + linked per-CVE `DEEP_DIVE.md` reports.
3. Review the aggregated outputs in `outDir`:
   - `EXECUTIVE_PORTFOLIO_SUMMARY.md` — Remaining open items categorized by criticality (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`), multi-run burn-down trend (`portfolio-history.jsonl`), Adaptive DAG Wave table & Mermaid flowchart, Corporate Parent BOM escalation rollup, quick wins vs. scrutiny backlog, per-application rollup links, and priority executive action queue.
   - `execution-plan.json`, `tickets-export.json`/`.csv` (including deduplicated `PLATFORM_PARENT_BOM_ESCALATION` tickets), `runs/<runId>/` immutable archive, `portfolio-report.csv`, and `portfolio-metrics.json`.
4. For deep interactive remediation of Track D items across subagents, dispatch subagents **wave-by-wave** following `portfolio-plan` (passing Wave `k` outcomes to Wave `k+1`), and then call `foss_sca` (`action: "portfolio-aggregate"`, `repoDirs: [...]`) to refresh the executive summary and trend ledger.
