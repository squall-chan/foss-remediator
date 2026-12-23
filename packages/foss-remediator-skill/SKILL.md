---
name: foss-remediator
description: Dual-mode pure-Markdown agentskills.io skill for polyglot minimal-impact FOSS remediation — runs standalone with native tools or accelerated with an optional Cyber Core Harness.
cyber_task: foss-remediation
version: 3.3.0
guardrails: GR-001,GR-002,GR-003,GR-004,GR-005,GR-007,GR-008,GR-009,GR-010v2,STOP-003
---

# FOSS Vulnerability Remediator (Dual-Mode Skill)

Pure Markdown (`SKILL.md` + `references/*.md` — 0 code, 0 private internals) per `agentskills.io`; 0 files added to target repos.

## Execution Modes (Auto-Detect First)

- **Standalone Mode (No Harness):** Run with native tools (`git`, `rg`, `mvn`/`npm`/`pytest`/`go`/`dotnet`, `curl`, `sha256sum`, `tar`) per [references/standalone-manual-workflow.md](references/standalone-manual-workflow.md). Sequential, higher tokens, self-enforced guardrails.
- **Optional Harness Mode:** If `cli.mjs` is present, prefer [references/cli-and-portfolio-guide.md](references/cli-and-portfolio-guide.md) for `0`-token Quick Wins, DAG parallelism, hard guardrails, SQLite ledger, `.xlsx`, and dashboards.

## Core Principles

1. **Tools First, LLM Where It Counts:** Use CLI tools for discovery/builds; focus LLMs on Track D/E, retired methods, context tests, and OODA pivots.
2. **IQ REST->CLM Fallback, Nexus & External Fix URL:** Query internal IQ REST first (`Agent.md`); on fail/miss, run `clm-maven-plugin:evaluate` (`nexus-iq-cli` non-Maven). Keep minor fixes in Tier 1; Nexus is golden source (Confluence=SOP). Only if no internal fix exists, find & record external fix version + URL (record-only, never apply).
3. **Real Builds, Generous Timeouts & OODA (`STOP-003`):** Branch `main`; allow `15–30m+`; pivot (`T1->T2->T3`); static-only/failed builds are never `prReady`.
4. **Minimal Impact, Multi-Level Parents & EOL (`GR-005`, `GR-009`):** `<= 5` non-test files, `<= 150` lines; reject `< 3m` EOL; resolve multi-level Maven `<parent>` closest-first (Rank-1 DM on opaque/unresolved parents).
5. **NEVER Static Test Templates (`GR-010v2`):** LLM-synthesize tests from `±12`-line call sites, return usage, CVE/failure modes, retired methods & `P1`–`P12` with **6-tag comments**.
6. **3-Tier PR Delivery (`/workspace/{repoSlug}`):** Emit `tier-1-quick-wins/`, `tier-2-track-d-major/` (`T1+D`), `tier-3-track-e-nofix-eol/` (`T1` only, no `T2`), outside reports, per-tier logs, CVE tables & archive cleanup.

## 6-Phase Workflow

| Phase | Standalone Native (No Harness) | Optional Harness CLI |
| --- | --- | --- |
| **0 — Pre-Flight** | Toolchain check, branch `main`, `Agent.md`. | `preflight`, `sdlc-context`, `daily-run` |
| **1 — Triage** | Dep tree + `rg` reachability + IQ/OSV/EOL (`>=3m`). | `triage --min-eol-months 3` |
| **1.5 — Tests** | Read `±12` lines + returns; `P1`–`P12` + 6 tags. | `impact`, `test-context`, `gen-tests` |
| **2 — Lock** | Pass tests + `P12` mutant kill/revert; `sha256sum`. | `characterize`, `seal-baseline` |
| **3–4 — Verify** | Checkpoint, minimal/retired fix, real build, rescan. | `remediate`, `verify`, `rescan`, `ci-gate` |
| **5 — Deliver** | Build `/workspace/{repoSlug}` 3-tier bundles + archive. | `evidence`, `review-report`, `tiered-package` |

## References

- [references/standalone-manual-workflow.md](references/standalone-manual-workflow.md) — Zero-harness manual recipes.
- [references/remediation-tracks-and-eol.md](references/remediation-tracks-and-eol.md) — 5-track matrix, 3-tier isolation, `>= 3m` EOL.
- [references/testing-principles-and-confidence.md](references/testing-principles-and-confidence.md) — Zero Static Templates (`GR-010v2`), `P1`–`P12`, 6-tag comments.
- [references/hkma-governance-and-blast-radius.md](references/hkma-governance-and-blast-radius.md) — HKMA TM-G-1/C-RAF, blast score, `GR-001`..`GR-010v2` + `STOP-003`.
- [references/cli-and-portfolio-guide.md](references/cli-and-portfolio-guide.md) — Optional Cyber Core Harness CLI & dashboards.
