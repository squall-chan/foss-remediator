---
name: foss-run
description: "Run the full Phase 1-5 minimal-impact FOSS vulnerability remediation workflow on the current workspace."
---

Using the `foss-orchestrator` workflow and the `foss-remediator` MCP tools (`foss_repo_map`, `foss_sca`, `foss_impact`, `foss_test_gen`, `foss_vex`, `foss_state`, `foss_golden_master`, `foss_audit`), triage the CI scan report (CSV, Trivy, OSV, CycloneDX, or SARIF), execute Tracks A–D with sealed characterization tests and minimal impact, pause Track E cleanly at `PROPOSAL_READY`, and emit `.foss-remediator/evidence/HUMAN_REVIEW_REPORT.md`.
