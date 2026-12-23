---
name: foss-remediator
description: Standalone pure-Markdown agentskills.io skill for polyglot minimal-impact FOSS vulnerability remediation using native repository and build CLI tools.
cyber_task: foss-remediation
version: 3.3.0
guardrails: GR-001,GR-002,GR-003,GR-004,GR-005,GR-007,GR-008,GR-009,GR-010v2,STOP-003
---

# FOSS Vulnerability Remediator (Standalone Pure-Markdown Skill)

100% pure Markdown (`SKILL.md` + `references/*.md` — ZERO code, ZERO external runtime dependencies) per `agentskills.io`; adds zero files to target repos.

Execute every phase directly with standard native tools (`git`, `rg`/`grep`, `mvn`/`gradle`/`npm`/`pytest`/`go`/`dotnet`/`cargo`, `curl`, `sha256sum`, `tar`) per [references/standalone-manual-workflow.md](references/standalone-manual-workflow.md).

## Core Principles

1. **Native Tools First, LLM Reasoning Where It Counts:** Use native build, dependency-tree, and search tools for mechanical discovery and builds; focus LLM reasoning on Track D/E migrations, retired-method fixes, context-specific tests, and dynamic OODA build pivots.
2. **Internal IQ / Nexus First + Public Failover:** Check `Agent.md` for internal Sonatype IQ & Nexus URLs first, falling back to OSV.dev, NVD, CISA KEV, FIRST EPSS, and `endoflife.date` when unreachable. Confluence/docs are SOP/architecture guidance only.
3. **Real Builds, Generous Timeouts & OODA (`STOP-003`):** Branch from `main`; allow `15–30m+` build timeouts; pivot dynamically (`Tier 1 -> Tier 2 -> Tier 3`); static-only or failed builds are never `prReady`.
4. **Minimal Impact & EOL (`GR-005`, `GR-009`):** No big-bang refactoring (`<= 5` non-test files, `<= 150` net lines per CVE); reject `< 3m` EOL versions.
5. **NEVER Static Test Templates (`GR-010v2`):** LLM-synthesize all tests from `±12`-line call sites, return usage, CVE/failure modes, retired methods, and `P1`–`P12` with **6-tag developer comments**.
6. **3-Tier PR Delivery (`/workspace/{repoSlug}`):** Emit `tier-1-quick-wins/`, `tier-2-track-d-major/` (`T1+D`), and `tier-3-track-e-nofix-eol/` (`T1` only, no `T2`) with outside reports, separate build logs, CVE breakdowns, and compressed archive cleanup.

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
