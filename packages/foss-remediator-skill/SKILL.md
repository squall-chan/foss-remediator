---
name: foss-remediator
description: Pure-Markdown agentskills.io skill for polyglot minimal-impact FOSS remediation: internal Sonatype IQ discovery, 5-track SemVer minor-first >=3m EOL routing, LLM confidence tests, SQLite snapshots, and HKMA reports.
cyber_task: foss-remediation
version: 3.1.0
guardrails: GR-001,GR-002,GR-003,GR-004,GR-005,GR-007,GR-008,GR-009,GR-010v2,STOP-003
---

# FOSS Vulnerability Remediator (Thin Pure-Markdown Skill)

100% pure Markdown (`SKILL.md` + `references/*.md` — ZERO code and ZERO proprietary intelligence) per `agentskills.io`. Equips onto `@hkbank/cyber-core-harness` (`private: true`) with zero files added to target repos (state isolates in `.foss-remediator/`). Pair with `@hkbank/opencode-foss-guardrail` for hard guardrails.

## Core Principles

1. **Internal Sonatype IQ First + Multi-Nexus:** Triage in internal Sonatype IQ first (`0` internet calls), falling back to OSV/NVD/KEV/EPSS only if IQ is unreachable (`> 10s`) or lacks a fix. Reconcile versions against non-quarantined internal Nexus (`nexus-check`).
2. **Minor-First -> Major -> No-Fix:** Resolve Track A (OpenVEX), B (dead removal), and C (same-major `>= 3m` EOL minor/patch) first at `0` LLM tokens; escalate Track D (major) and E (no-fix / `< 3m` EOL) with impact and seam tests without stopping midway.
3. **NEVER Static-Only Verification (`STOP-003`):** Always run real native builds/tests (`verifyBuild = true`) from `main` with live `[ALIVE]` logs. Static-only or failed builds are never `prReady`.
4. **Minimal Impact (`GR-005`, `GR-009`):** No big-bang refactoring (`<= 5` non-test files, `<= 150` lines); reject `< 3m` EOL versions.
5. **Bounded Context & Zero Polling:** Use `repo-map.json` slices (`<= 1,500` tokens), plain-English walkthroughs, SQLite daily snapshots + IQ report URLs, per-repo `evidence-bundles/`, and webhooks + `RUN_COMPLETE.json`.
6. **NEVER Static Test Templates (`GR-010v2`):** Static scaffolds (`action: "scaffold"`) are blocked. Synthesize every test via LLM from repo call-site snippets (methods, args, **return-value usage**), CVE context, failure modes, and `P1`–`P12`, with **6-tag developer comments** (`CVE`, `Call-Site`, `Return-Contract`, `Failure-Mode`, `Principles`, `Rationale`), enforced by `cli.mjs ci-gate`.

## 6-Phase Workflow

| Phase | Actions | Outcome |
| --- | --- | --- |
| **0 — Pre-Flight** | `preflight`, `sdlc-context`, `daily-run` / `portfolio-run` | Verify mirrors & `Agent.md`; run adaptive DAG waves. |
| **1 — Triage** | `triage --min-eol-months 3` | Route Tracks A (VEX), B (removal), C (minor), D (major), E (no-fix). |
| **1.5 — Tests** | `impact`, `test-context`, `gen-tests --require-structured-comments` | Extract snippets + failure modes; LLM-synthesize grounded tests (`>= 80%`). |
| **2 — Lock** | `characterize`, `seal-baseline` | Pass baseline tests + `P12` mutant kill; SHA-256 seal (`GR-001`, `GR-002`). |
| **3–4 — Verify** | `remediate`, `verify`, `rescan`, `ci-gate` | Minimal fix + real build + offline exploit proof + SCA rescan + `ci-gate`. |
| **5 — Evidence** | `evidence`, `review-report` | Emit `HUMAN_REVIEW_REPORT.md` and per-CVE proposals for sign-off. |

## References

- [references/cli-and-portfolio-guide.md](references/cli-and-portfolio-guide.md) — Daily-run CLI, portfolio retry/aggregate, adaptive parallelism, caching, offline `prefetch-intel`.
- [references/remediation-tracks-and-eol.md](references/remediation-tracks-and-eol.md) — 5-track routing matrix and `>= 3m` EOL horizon math.
- [references/testing-principles-and-confidence.md](references/testing-principles-and-confidence.md) — Zero Static Templates (`GR-010v2`), `P1`–`P12`, 6-tag comments, and `ci-gate`.
- [references/hkma-governance-and-blast-radius.md](references/hkma-governance-and-blast-radius.md) — HKMA TM-G-1 / C-RAF, blast score, and `GR-001`..`GR-010v2` + `STOP-003`.
