---
name: foss-remediator
description: Pure-Markdown agentskills.io skill for polyglot minimal-impact FOSS remediation: internal Sonatype IQ discovery, 3-tier PR packages, dynamic OODA builds, LLM confidence tests, Excel/MD CVE breakdowns, and HKMA reports.
cyber_task: foss-remediation
version: 3.2.0
guardrails: GR-001,GR-002,GR-003,GR-004,GR-005,GR-007,GR-008,GR-009,GR-010v2,STOP-003
---

# FOSS Vulnerability Remediator (Thin Pure-Markdown Skill)

100% pure Markdown (`SKILL.md` + `references/*.md` — ZERO code, ZERO private core internals) per `agentskills.io`. Equips onto `@hkbank/cyber-core-harness` (`private: true`) with zero files added to target repos. Pair with `@hkbank/opencode-foss-guardrail` for hard guardrails.

## Core Principles

1. **Computation First, Inference on Top:** Resolve Track A/B/C Quick Wins, IQ REST-first discovery, Nexus ladders, native builds, and 3-tier packaging at `0` LLM tokens; wake LLMs only for Track D/E, retired-method fixes, context-specific tests, and dynamic build pivots.
2. **Internal Sonatype IQ First + Multi-Nexus:** Triage in internal Sonatype IQ first (`0` internet calls), falling back to OSV/NVD/KEV/EPSS after `10s`. Validate versions & replacements against internal Nexus; Confluence is SOP/architecture guidance only.
3. **Real Builds, Adaptive Timeouts & Dynamic OODA (`STOP-003`):** Build from `main` with generous activity-aware timeouts (`15–30m+`), live `[ALIVE]` logs, and dynamic OODA pivots (`Tier 1 -> Tier 2 -> Tier 3`); static-only/failed builds are never `prReady`.
4. **Minimal Impact & EOL (`GR-005`, `GR-009`):** No big-bang refactoring (`<= 5` non-test files, `<= 150` lines); reject `< 3m` EOL versions.
5. **NEVER Static Test Templates (`GR-010v2`):** Static scaffolds are blocked. Synthesize all tests via LLM from line-numbered call sites, return-value usage, CVE context, failure modes, retired methods, Confluence architecture, and `P1`–`P12`, with **6-tag developer comments**, enforced by `ci-gate`.
6. **3-Tier PR Delivery (`/workspace/{repoSlug}`), Excel & Archive:** Emit `tier-1-quick-wins/`, `tier-2-track-d-major/` (Tier 1 + D), and `tier-3-track-e-nofix-eol/` (Tier 1 ONLY, no Tier 2) with outside reports, separate build logs, Excel/MD CVE breakdowns, extreme archive cleanup, and senior KPI summaries.

## 6-Phase Workflow

| Phase | Actions | Outcome |
| --- | --- | --- |
| **0 — Pre-Flight** | `preflight`, `sdlc-context`, `daily-run` / `portfolio-run` | Verify mirrors & `Agent.md`; run adaptive DAG waves. |
| **1 — Triage** | `triage --min-eol-months 3` | Route Tracks A (VEX), B (removal), C (minor), D (major), E (no-fix). |
| **1.5 — Tests** | `impact`, `test-context`, `gen-tests --require-structured-comments` | Extract call-site lines + failure modes; LLM-synthesize tests (`>= 80%`). |
| **2 — Lock** | `characterize`, `seal-baseline` | Pass baseline tests + `P12` mutant kill; SHA-256 seal (`GR-001`, `GR-002`). |
| **3–4 — Verify** | `remediate`, `verify`, `rescan`, `ci-gate` | Minimal/retired-method fix + real build + exploit proof + rescan + `ci-gate`. |
| **5 — Deliver** | `evidence`, `review-report`, `tiered-package` | Emit `/workspace/{repoSlug}` 3-tier PR bundles, `.xlsx`, and extreme archive. |

## References

- [references/cli-and-portfolio-guide.md](references/cli-and-portfolio-guide.md) — Daily-run CLI, 3-tier `/workspace/{repoSlug}` packager, adaptive timeouts, `.xlsx`, and `prefetch-intel`.
- [references/remediation-tracks-and-eol.md](references/remediation-tracks-and-eol.md) — 5-track routing matrix, 3-tier PR inheritance rules, and `>= 3m` EOL horizon.
- [references/testing-principles-and-confidence.md](references/testing-principles-and-confidence.md) — Zero Static Templates (`GR-010v2`), `P1`–`P12`, 6-tag comments, and `ci-gate`.
- [references/hkma-governance-and-blast-radius.md](references/hkma-governance-and-blast-radius.md) — HKMA TM-G-1 / C-RAF, blast score, and `GR-001`..`GR-010v2` + `STOP-003`.
