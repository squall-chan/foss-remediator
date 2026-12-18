---
name: foss-run
description: "Run the Computation-First Phase 1-5 minimal-impact FOSS vulnerability remediation workflow on the current workspace (0 LLM tokens for Tracks A/B/C)."
---

Follow the Computation-First workflow (do NOT burn 8–15 manual MCP calls on clean Quick Wins):
1. Call MCP tool `foss_sca` (`action: "single-run"`, `verifyBuild: true`, `allowAutoCodemod: true`) first. This executes SDLC/IQ/Nexus triage, 5-layer reachability, Tracks A/B/C Quick Wins, Tier-0.5 AST codemods, real native build verification, 4-stage build recovery, and report generation in **1 deterministic call**.
2. Inspect ONLY the returned `escalations[]` array:
   - For Track D/E tests: call `foss_test_gen` (`action: "synthesis-context"` — NEVER static templates), synthesize repo-grounded tests with 6-tag structured developer rationale comments (`CVE`, `Call-Site`, `Return-Contract`, `Failure-Mode`, `Principles`, `Rationale`), and run `foss_test_gen` (`action: "verify-and-seal"`).
   - For unrecovered build failures or bespoke Track D edits: apply bounded surgical fixes grounded in `BUILD_FAILURE_PACKET.json` / `code-graph` slices.
3. Finish any LLM-edited workspace with `foss_audit` (`action: "verify-all"`) and `foss_audit` (`action: "ci-gate"`), then present `.foss-remediator/evidence/HUMAN_REVIEW_REPORT.md` for human sign-off.
