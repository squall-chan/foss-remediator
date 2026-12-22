---
name: foss-remediator
description: Dual-mode pure-Markdown agentskills.io skill for polyglot minimal-impact FOSS remediation — runs standalone with native tools or accelerated with an optional Cyber Core Harness.
cyber_task: foss-remediation
version: 3.3.0
guardrails: GR-001,GR-002,GR-003,GR-004,GR-005,GR-007,GR-008,GR-009,GR-010v2,STOP-003
---

# FOSS Vulnerability Remediator (Dual-Mode Skill)

100% pure Markdown (`SKILL.md` + `references/*.md` — ZERO code, ZERO private internals) per `agentskills.io`; zero files added to target repos.

## Execution Modes (Auto-Detect First)

- **Standalone Mode (Default — No Harness):** Without `cli.mjs`, run all phases with native tools (`git`, `rg`, `mvn`/`npm`/`pytest`/`go`/`dotnet`, `curl`, `sha256sum`, `tar`) per [references/standalone-manual-workflow.md](references/standalone-manual-workflow.md). Sequential, higher LLM token use, self-enforced guardrails.
- **Optional Harness Mode:** If `cli.mjs` is present, prefer [references/cli-and-portfolio-guide.md](references/cli-and-portfolio-guide.md) for `0`-token Quick Wins, DAG parallelism, hard guardrails, SQLite ledger, `.xlsx`, and dashboards.

## Core Principles

1. **Tools First, LLM Where It Counts:** Use native build/search tools (or harness CLI) for discovery & builds; focus LLMs on Track D/E, retired-method fixes, context-specific tests, and OODA pivots.
2. **Internal IQ First + Nexus Golden Source:** Check internal Sonatype IQ (`Agent.md`) first (`10s` failover to OSV/NVD/KEV/EPSS). Validate versions against Nexus; Confluence is SOP/architecture guidance only.
3. **Real Builds, Generous Timeouts & OODA (`STOP-003`):** Branch from `main`; allow `15–30m+` timeouts; pivot dynamically (`Tier 1 -> Tier 2 -> Tier 3`); static-only or failed builds are never `prReady`.
4. **Minimal Impact & EOL (`GR-005`, `GR-009`):** No big-bang refactoring (`<= 5` non-test files, `<= 150` net lines); reject `< 3m` EOL versions.
5. **NEVER Static Test Templates (`GR-010v2`):** LLM-synthesize all tests from `±12`-line call sites, return usage, CVE/failure modes, retired methods, and `P1`–`P12` with **6-tag developer comments**.
6. **3-Tier PR Delivery (`/workspace/{repoSlug}`):** Emit `tier-1-quick-wins/`, `tier-2-track-d-major/` (`T1+D`), and `tier-3-track-e-nofix-eol/` (`T1` only, no `T2`) with outside reports, separate build logs, CVE breakdowns, and archive cleanup.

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
