---
description: Run 1-call 0-token Phase 1 source mapping, reachability triage, internal IQ-first + Nexus reconciliation, SemVer/EOL track routing, and OpenVEX emission.
agent: foss-orchestrator
---

Perform deterministic 1-call Phase 1 triage on `$ARGUMENTS` (do NOT burn multiple sequential tool turns):
1. Call `foss_sca` with `action: "single-run"` and `applyQuickWins: false` (plus any CSV path provided in `$ARGUMENTS`).
   - This computes `repo-map.json` + `code-graph.sqlite`, runs 5-layer fail-closed reachability, triages internal Sonatype IQ -> Multi-Nexus with SemVer minor-first & `>= 3m` EOL (`GR-009`), emits Track A OpenVEX v0.2.0 documents, and generates Track D/E impact & test-synthesis briefs in **1 deterministic call**.
2. Return a concise prioritized triage table grouped by Quick Wins (Tracks B/C/A) vs. Scrutiny (Tracks D/E) with links to generated deep dives.
