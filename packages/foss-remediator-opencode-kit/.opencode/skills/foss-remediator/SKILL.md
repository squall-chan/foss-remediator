---
name: foss-remediator
description: Self-contained agentskills.io skill + zero-dep Node CLI helpers for polyglot minimal-impact FOSS remediation.
cyber_task: foss-remediation
version: 3.5.0
guardrails: GR-001,GR-002,GR-003,GR-004,GR-005,GR-007,GR-008,GR-009,GR-010v2,STOP-003
---

# FOSS Vulnerability Remediator (OpenCode Skill + CLI Helpers)

Self-contained `agentskills.io` skill (`SKILL.md` + `references/*.md` + 6 zero-dep `scripts/lite-*.mjs`; 0 plugins, 0 DB, 0 target-repo files).

Run `scripts/lite-{scan,triage,remediate,gate,package,install}.mjs` + native CLIs per [references/standalone-manual-workflow.md](references/standalone-manual-workflow.md) & `scripts/README.md`.

## Core Principles

1. **Computation First (`scripts/lite-*.mjs`):** Run `lite-scan` (batch), `lite-triage` (parallel multi-Nexus), `lite-remediate` (T1 bumper), `lite-gate` (`verify-all`/`mutate-check`) & `lite-package` (`export-tier`/`emit-vex`/`archive`) first; reserve LLM for Track D/E, retired-method fixes, context tests & OODA pivots.
2. **IQ REST->CLM, Multi-Nexus & External Gate:** Read `Agent.md` (`GR-004`); IQ REST -> `clm-maven-plugin:evaluate` (`nexus-iq-cli` non-Maven) on fail/miss + live post-scan. Nexus=golden source (Confluence=SOP). `lite-triage` enforces `>=90d` EOL (`GR-009`) + 72h cooldown (KEV bypass) & ONLY records 8-col external versions+URLs when internal misses advisory min (never apply).
3. **Real Builds & OODA (`STOP-003`):** Branch `main`; `verify-all` enforces sanitized env (`GR-004`), `<2s` 403/401 abort, adaptive `1.5x->2.0x` timeouts, manual polyglot runtime pins (`--java-home`/`--node-home`/etc.), `testsExecuted>=1`, zero skip flags (`GR-003`).
4. **Minimal Impact & N-Level Parents (`GR-005`):** `<=5` files, `<=150` lines (`check-blast`); resolve N-level `<parent>` closest-first (`lite-scan` + `~/.m2` + `help:effective-pom`, Rank-1 DM on opaque parents, never detach corporate POMs).
5. **NEVER Static Test Templates (`GR-010v2`):** LLM-synthesize tests from `lite-scan` anatomy (`±12` lines, return bindings, endpoints, failure hints) & `P1`–`P12` with **6-tag comments**; verify via `audit-tests`, `mutate-check` (`P12`) & `seal`.
6. **3-Tier + Separate External Delivery (`/workspace/{repoSlug}`):** Run `export-tier` (`1`, `2=T1+D`, `3=T1` only no `T2`, `quick-wins-external`, `track-D-external`) with **table-format explanations in every report & `PR_DESCRIPTION.md`**, `emit-vex` & verified `archive` (no `archive.sha256` sidecar).

## 6-Phase Workflow

| Phase | Script + Native Actions | Outcome |
| --- | --- | --- |
| **0 — Pre-Flight** | Toolchain, branch `main`, `Agent.md`, `lite-scan`. | Clean branch + parent map. |
| **1 — Triage** | `help:effective-pom` + IQ REST/CLM + `lite-triage` + `lite-scan --triage-json`. | SSVC Tracks A–E & 8 cols. |
| **1.5 — Tests** | Feed `lite-scan` anatomy + failure hints; author `P1`–`P12` + 6 tags. | Context tests (`GR-010v2`). |
| **2 — Lock** | `lite-gate audit-tests` + `mutate-check` (`P12`) + `seal`. | Sealed baseline (`GR-001/002`). |
| **3–4 — Verify** | `lite-remediate` (T1) + LLM (T2/T3) + `verify-all` + rescan. | `CI-GATE-01`..`09` (`STOP-003`). |
| **5 — Deliver** | `lite-package emit-vex` + `export-tier` + `archive` + brief. | Table reports + HITL stop. |

## References

- [references/standalone-manual-workflow.md](references/standalone-manual-workflow.md) — 6-phase CLI recipes.
- [references/remediation-tracks-and-eol.md](references/remediation-tracks-and-eol.md) — Tracks A–E, 3-tier isolation & `>=3m` EOL.
- [references/testing-principles-and-confidence.md](references/testing-principles-and-confidence.md) — Zero Static Templates (`GR-010v2`), `P1`–`P12` & 6 tags.
- [references/hkma-governance-and-blast-radius.md](references/hkma-governance-and-blast-radius.md) — HKMA TM-G-1/C-RAF, blast score & guardrails.
