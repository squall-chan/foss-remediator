---
description: Run divide-and-conquer parallel application-level FOSS remediation from a full-inventory CI CSV and generate the Executive Portfolio Summary with criticality breakdown and burn-down trend.
agent: foss-orchestrator
---

Run adaptive DAG wave portfolio remediation on `$ARGUMENTS`:
1. **Never blindly fan out parallel subagents** when shared corporate Parent POMs, imported BOMs, or internal libraries may exist in the same CSV. First inspect the dependency wave DAG (`cli.mjs portfolio-plan --csv <path> --repo-map <map>`) or call `foss_sca` with `action: "portfolio-run"` (passing `csvPath`, optional `repoMapPath`, `outDir`, and `concurrency`, default `4`), which runs the **Adaptive DAG Wave Scheduler** automatically:
   - **Wave 0** runs upstream Parent POM / BOM repos **and** unrelated independent apps (React, Python, standalone Java) concurrently at full parallelism.
   - **Wave 1+** runs downstream consumer apps strictly after their upstream wave completes, propagating Wave `k` outcomes (`UPGRADED` planned version vs. `BLOCKED_MAJOR`/`BLOCKED_NO_FIX`/`FAILED`) and adapting live concurrency via the AIMD governor.
2. Within each isolated workspace, the harness runs Two-Pass Parent/BOM-first remediation:
   - Applies safe **Quick Wins** upfront (Parent/BOM same-major bumps + child subsumption, Track B unused dependency removals, Track C minor/patch upgrades with >= 3-month EOL, Track A OpenVEX attestations).
   - Performs **Scrutiny** deep-dives (Track D major-upgrade impact + 6-dimension confidence test plans, compatibility-blocked child pins bundled with parents, Track E 5-option proposals paused by `GR-008`, corporate parent Platform escalations).
   - Emits per-application concise `HUMAN_REVIEW_REPORT.md` (including Upstream PR Merge Order notices) + linked per-CVE `DEEP_DIVE.md` reports.
3. Review the aggregated outputs in `outDir`:
   - `EXECUTIVE_PORTFOLIO_SUMMARY.md` — Remaining open items categorized by criticality (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`), multi-run burn-down trend (`portfolio-history.jsonl`), Adaptive DAG Wave table & Mermaid flowchart, Corporate Parent BOM escalation rollup, quick wins vs. scrutiny backlog, per-application rollup links, and priority executive action queue.
   - `execution-plan.json`, `tickets-export.json`/`.csv` (including deduplicated `PLATFORM_PARENT_BOM_ESCALATION` tickets), `runs/<runId>/` immutable archive, `portfolio-report.csv`, and `portfolio-metrics.json`.
4. For deep interactive remediation of Track D items across subagents, dispatch subagents **wave-by-wave** following `portfolio-plan` (passing Wave `k` outcomes to Wave `k+1`), and then call `foss_sca` (`action: "portfolio-aggregate"`, `repoDirs: [...]`) to refresh the executive summary and trend ledger.
