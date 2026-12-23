---
name: foss-remediator
description: Self-contained agentskills.io skill with zero-dependency Node.js CLI helpers for polyglot minimal-impact FOSS vulnerability remediation.
cyber_task: foss-remediation
version: 3.4.0
guardrails: GR-001,GR-002,GR-003,GR-004,GR-005,GR-007,GR-008,GR-009,GR-010v2,STOP-003
---

# FOSS Vulnerability Remediator (OpenCode Skill + CLI Helpers)

Self-contained `agentskills.io` skill (`SKILL.md` + `references/*.md` + zero-dep `scripts/lite-*.mjs`; 0 plugins, 0 DB, 0 files added to target repos).

Run deterministic steps with `scripts/lite-{scan,triage,gate,package}.mjs` + native CLIs (`git`, `rg`, `mvnw`/`npm`/`pytest`/`go`/`dotnet`/`cargo`) per [references/standalone-manual-workflow.md](references/standalone-manual-workflow.md) & `scripts/README.md`.

## Core Principles

1. **Computation First (`scripts/lite-*.mjs`):** Run `lite-scan.mjs`, `lite-triage.mjs`, `lite-gate.mjs` & `lite-package.mjs` first; reserve LLM for Track D/E migrations, retired-method fixes, context tests & OODA pivots.
2. **IQ REST->CLM Fallback, Nexus & Record-Only External Fix:** Read `Agent.md` (no secrets `GR-004`); IQ REST first -> `clm-maven-plugin:evaluate` (`nexus-iq-cli` non-Maven) on fail/miss + live post-scan. Keep minor fixes in Tier 1; Nexus=golden source (Confluence=SOP). ONLY when no internal fix exists, `lite-triage.mjs` records external fix version+URL (record-only, never apply). Use `npm --ignore-scripts` & 72h cooldown (KEV bypass).
3. **Real Builds & OODA (`STOP-003`):** Branch `main`; run `lite-gate.mjs verify-build` (`20m`, `testsExecuted>=1`, zero skip flags `GR-003`); pivot (`T1->T2->T3`); failed/0-test builds are never `prReady`.
4. **Minimal Impact, Multi-Level Parents & EOL (`GR-005`, `GR-009`):** `<=5` files, `<=150` lines (`lite-gate.mjs check-blast`); reject `<3m` EOL; resolve multi-level Maven `<parent>` closest-first (`help:effective-pom`, Rank-1 DM on opaque parents, never detach corporate/grandparent POMs).
5. **NEVER Static Test Templates (`GR-010v2`):** LLM-synthesize tests from `±12`-line snippets, return usage, failure modes & `P1`–`P12` with **6-tag comments**; `lite-gate.mjs audit-tests` & `seal`.
6. **3-Tier Delivery (`/workspace/{repoSlug}`):** Run `lite-package.mjs export-tier` (`T1`, `T2=T1+D`, `T3=T1` only, no `T2`) + `archive`.

## 6-Phase Lite-Accelerated Workflow

| Phase | Script + Native Actions | Outcome |
| --- | --- | --- |
| **0 — Pre-Flight** | Check toolchain, branch `main`, `Agent.md`, `lite-scan.mjs`. | Clean branch + parent map. |
| **1 — Triage** | `help:effective-pom` + IQ REST/CLM + `lite-triage.mjs` + 5-layer `rg`. | SSVC Tracks A–E & external URLs. |
| **1.5 — Tests** | Use `lite-scan.mjs` `±12`-line snippets; author `P1`–`P12` + 6 tags. | Context tests (`GR-010v2`). |
| **2 — Lock** | `lite-gate.mjs audit-tests` + pass baseline + `P12` + `seal`. | Sealed baseline (`GR-001/002`). |
| **3–4 — Verify** | 3-tier branches, `lite-gate.mjs verify-build` + `check-blast`, rescan. | `CI-GATE-01`..`09` (`STOP-003`). |
| **5 — Deliver** | `lite-package.mjs export-tier` (T1/T2/T3) + `archive` + review brief. | PR-ready bundles + HITL stop. |

## References

- [references/standalone-manual-workflow.md](references/standalone-manual-workflow.md) — Step-by-step native CLI recipes across all 6 phases.
- [references/remediation-tracks-and-eol.md](references/remediation-tracks-and-eol.md) — 5-track matrix, 3-tier isolation, and `>= 3m` EOL rule.
- [references/testing-principles-and-confidence.md](references/testing-principles-and-confidence.md) — Zero Static Templates (`GR-010v2`), `P1`–`P12`, and 6-tag developer comments.
- [references/hkma-governance-and-blast-radius.md](references/hkma-governance-and-blast-radius.md) — HKMA TM-G-1/C-RAF, blast score, and `GR-001`..`GR-010v2` + `STOP-003`.
