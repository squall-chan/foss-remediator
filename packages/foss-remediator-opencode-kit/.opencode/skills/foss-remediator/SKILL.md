---
name: foss-remediator
description: Self-contained agentskills.io skill with zero-dependency Node.js CLI helpers for polyglot minimal-impact FOSS vulnerability remediation.
cyber_task: foss-remediation
version: 3.5.0
guardrails: GR-001,GR-002,GR-003,GR-004,GR-005,GR-007,GR-008,GR-009,GR-010v2,STOP-003
---

# FOSS Vulnerability Remediator (OpenCode Skill + CLI Helpers)

Self-contained `agentskills.io` skill (`SKILL.md` + `references/*.md` + 6 zero-dep `scripts/lite-*.mjs`; 0 plugins, 0 DB, 0 target-repo files).

Run `scripts/lite-{scan,triage,remediate,gate,package,install}.mjs` + native CLIs (`git`, `rg`, `mvnw`/`npm`/`pytest`/`go`/`dotnet`/`cargo`) per [references/standalone-manual-workflow.md](references/standalone-manual-workflow.md) & `scripts/README.md`.

## Core Principles

1. **Computation First (`scripts/lite-*.mjs`):** Run `lite-scan.mjs` (batch), `lite-triage.mjs` (parallel multi-Nexus), `lite-remediate.mjs` (T1 bumper), `lite-gate.mjs` (`verify-all`/`mutate-check`) & `lite-package.mjs` (`export-tier`/`emit-vex`/`archive`) first; reserve LLM for Track D/E, retired-method fixes, context tests & OODA pivots.
2. **IQ REST->CLM, Multi-Nexus & External Gate:** Read `Agent.md` (`GR-004`); IQ REST -> `clm-maven-plugin:evaluate` (`nexus-iq-cli` non-Maven) on fail/miss + live post-scan. Keep minor fixes in T1; Nexus=golden source (Confluence=SOP). `lite-triage.mjs` checks `>=90d` EOL (`GR-009`) + 72h cooldown (KEV bypass) & ONLY records external fix version+URL when internal latest misses advisory min (never apply).
3. **Real Builds & OODA (`STOP-003`):** Branch `main`; run `verify-all` (sanitized env `GR-004`, `<2s` 403/401 abort, rolling timeout, `testsExecuted>=1`, zero skip flags `GR-003`); pivot `T1->T2->T3`; failed/0-test builds are never `prReady`.
4. **Minimal Impact & N-Level Parents (`GR-005`):** `<=5` files, `<=150` lines (`check-blast`, tracked+untracked); resolve N-level `<parent>` closest-first (`lite-scan.mjs` + `~/.m2` + `help:effective-pom`, Rank-1 DM on opaque parents, never detach corporate POMs).
5. **NEVER Static Test Templates (`GR-010v2`):** LLM-synthesize tests from `lite-scan.mjs` anatomy (`±12` lines, return bindings, endpoints, failure hints) & `P1`–`P12` with **6-tag comments**; verify via `audit-tests`, `mutate-check` (`P12`) & `seal`.
6. **3-Tier Delivery (`/workspace/{repoSlug}`):** Run `export-tier` (`T1`, `T2=T1+D`, `T3=T1` only, no `T2`, table `PR_DESCRIPTION.md`, `--gate-json`, guide & `manifest.sha256`), `emit-vex` & `archive` (pure-Node fallback).

## 6-Phase Workflow

| Phase | Script + Native Actions | Outcome |
| --- | --- | --- |
| **0 — Pre-Flight** | Toolchain, branch `main`, `Agent.md`, `lite-scan.mjs`. | Clean branch + parent map. |
| **1 — Triage** | `help:effective-pom` + IQ REST/CLM + `lite-triage.mjs` + `lite-scan.mjs --triage-json`. | SSVC Tracks A–E & URLs. |
| **1.5 — Tests** | Feed `lite-scan.mjs` anatomy + failure hints; author `P1`–`P12` + 6 tags. | Context tests (`GR-010v2`). |
| **2 — Lock** | `lite-gate.mjs audit-tests` + `mutate-check` (`P12`) + `seal`. | Sealed baseline (`GR-001/002`). |
| **3–4 — Verify** | `lite-remediate.mjs` (T1) + LLM (T2/T3) + `verify-all` + rescan. | `CI-GATE-01`..`09` (`STOP-003`). |
| **5 — Deliver** | `lite-package.mjs emit-vex` + `export-tier` + `archive` + brief. | PR bundles + HITL stop. |

## References

- [references/standalone-manual-workflow.md](references/standalone-manual-workflow.md) — Step-by-step CLI recipes across all 6 phases.
- [references/remediation-tracks-and-eol.md](references/remediation-tracks-and-eol.md) — 5-track matrix, 3-tier isolation & `>=3m` EOL rule.
- [references/testing-principles-and-confidence.md](references/testing-principles-and-confidence.md) — Zero Static Templates (`GR-010v2`), `P1`–`P12` & 6-tag comments.
- [references/hkma-governance-and-blast-radius.md](references/hkma-governance-and-blast-radius.md) — HKMA TM-G-1/C-RAF, blast score & `GR-001`..`STOP-003`.
