---
name: foss-remediator
description: Standalone pure-Markdown agentskills.io skill for polyglot minimal-impact FOSS vulnerability remediation using native repository and build CLI tools.
cyber_task: foss-remediation
version: 3.3.0
guardrails: GR-001,GR-002,GR-003,GR-004,GR-005,GR-007,GR-008,GR-009,GR-010v2,STOP-003
---

# FOSS Vulnerability Remediator (Standalone Pure-Markdown Skill)

Pure Markdown (`SKILL.md` + `references/*.md` — 0 code, 0 external runtime dependencies) per `agentskills.io`; 0 files added to target repos.

Run every phase with native CLI tools (`git`, `rg`/`grep`, `mvn`/`gradle`/`npm`/`pytest`/`go`/`dotnet`/`cargo`, `curl`, `sha256sum`, `tar`) per [references/standalone-manual-workflow.md](references/standalone-manual-workflow.md).

## Core Principles

1. **Native Tools First, LLM Where It Counts:** Use native build/tree/search tools for discovery & builds; focus LLM reasoning on Track D/E migrations, retired-method fixes, context tests & OODA pivots.
2. **IQ REST->CLM Fallback, Nexus & External Fix URL:** Read `Agent.md` for IQ/Nexus URLs; query IQ REST first, falling back to `clm-maven-plugin:evaluate` (`nexus-iq-cli` non-Maven) on fail/miss. Keep minor fixes in Tier 1; Nexus is golden source (Confluence=SOP). Only if no internal fix exists, best-effort find & record external fix version + URL from reliable sources (record-only, never apply to manifests/code).
3. **Real Builds, Generous Timeouts & OODA (`STOP-003`):** Branch `main`; allow `15–30m+`; pivot (`Tier 1 -> Tier 2 -> Tier 3`); static-only/failed builds are never `prReady`.
4. **Minimal Impact, Multi-Level Parents & EOL (`GR-005`, `GR-009`):** `<= 5` non-test files, `<= 150` lines; reject `< 3m` EOL; resolve multi-level Maven `<parent>` closest-first (Rank-1 DM on opaque/unresolved parents).
5. **NEVER Static Test Templates (`GR-010v2`):** LLM-synthesize tests from `±12`-line call sites, return usage, CVE/failure modes, retired methods & `P1`–`P12` with **6-tag comments**.
6. **3-Tier PR Delivery (`/workspace/{repoSlug}`):** Emit `tier-1-quick-wins/`, `tier-2-track-d-major/` (`T1+D`), `tier-3-track-e-nofix-eol/` (`T1` only, no `T2`), outside reports, per-tier logs, CVE tables & archive cleanup.

## 6-Phase Native Workflow

| Phase | Native Actions | Outcome |
| --- | --- | --- |
| **0 — Pre-Flight** | Check toolchain, branch from `main`, read `Agent.md`. | Clean isolated remediation branch. |
| **1 — Triage** | Dep tree + `rg` reachability + IQ/OSV/EOL (`>=3m`). | Route Tracks A (VEX), B (removal), C (minor), D (major), E (no-fix). |
| **1.5 — Tests** | Read `±12` lines + return usage; author `P1`–`P12` tests + 6 tags. | Context-backed behavioral tests (`GR-010v2`). |
| **2 — Lock** | Pass baseline tests + manual `P12` mutant kill/revert; `sha256sum`. | Sealed baseline tests (`GR-001`, `GR-002`). |
| **3–4 — Verify** | Checkpoint, minimal/retired fix, real build, exploit proof, rescan. | 5-oracle verified build (`STOP-003`, `GR-005`). |
| **5 — Deliver** | Assemble `/workspace/{repoSlug}` 3-tier bundles + MD/CSV + archive. | PR-ready 3-tier bundles + HITL review stop. |

## References

- [references/standalone-manual-workflow.md](references/standalone-manual-workflow.md) — Step-by-step native CLI recipes across all 6 phases.
- [references/remediation-tracks-and-eol.md](references/remediation-tracks-and-eol.md) — 5-track matrix, 3-tier isolation, and `>= 3m` EOL rule.
- [references/testing-principles-and-confidence.md](references/testing-principles-and-confidence.md) — Zero Static Templates (`GR-010v2`), `P1`–`P12`, and 6-tag developer comments.
- [references/hkma-governance-and-blast-radius.md](references/hkma-governance-and-blast-radius.md) — HKMA TM-G-1/C-RAF, blast score, and `GR-001`..`GR-010v2` + `STOP-003`.
