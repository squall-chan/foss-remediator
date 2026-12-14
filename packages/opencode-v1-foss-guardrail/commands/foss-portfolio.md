---
description: Run divide-and-conquer parallel application-level FOSS remediation from a full-inventory CI CSV and generate the Executive Portfolio Summary with criticality breakdown and burn-down trend.
agent: foss-orchestrator
---

Run parallel portfolio remediation on `$ARGUMENTS`:
1. Call `foss_sca` with `action: "portfolio-run"`, passing `csvPath`, optional `repoMapPath`, `outDir`, and `concurrency` (default `4`).
2. The harness divides the CSV by application (`github_url`), runs each application in its own isolated workspace in parallel:
   - Applies safe **Quick Wins** upfront (Track B unused dependency removals, Track C minor/patch upgrades with >= 3-month EOL, Track A OpenVEX attestations).
   - Performs **Scrutiny** deep-dives (Track D major-upgrade impact + 6-dimension confidence test plans, Track E 5-option proposals paused by `GR-008`).
   - Emits per-application concise `HUMAN_REVIEW_REPORT.md` + linked per-CVE `DEEP_DIVE.md` reports.
3. Review the aggregated outputs in `outDir`:
   - `EXECUTIVE_PORTFOLIO_SUMMARY.md` — Remaining open items categorized by criticality (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`), multi-run burn-down trend (`portfolio-history.jsonl`), quick wins vs. scrutiny backlog, per-application rollup links, and priority executive action queue.
   - `portfolio-report.csv` and `portfolio-metrics.json` — machine-readable exports.
4. For deep interactive remediation of Track D items in parallel across subagents, dispatch one worker per application and then call `foss_sca` (`action: "portfolio-aggregate"`, `repoDirs: [...]`) to refresh the executive summary and trend ledger.
