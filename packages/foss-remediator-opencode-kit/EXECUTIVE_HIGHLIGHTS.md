# Executive Highlights — FOSS Remediator for OpenCode

**1-Page Leadership Brief** | *Zero Infrastructure · Regulated Minimal-Impact Remediation · 2-Minute Squad Rollout*

---

## What It Is (30-Second Pitch)

A **self-contained, drop-in AI engineering kit for OpenCode** that enables any application squad to triage, test, remediate, verify, and package FOSS vulnerability fixes directly in their developer environment — with **zero server setup, zero database, zero plugins, zero external npm packages, and zero files committed into application repositories**.

It combines a **5-agent specialist roster** with **8 zero-dependency Node.js CLI helpers** (`lite-scan`, `lite-triage`, `lite-runtime`, `lite-remediate`, `lite-gate`, `lite-package`, `lite-batch`, `lite-install`) to enforce **all 15 regulated FOSS remediation engineering principles** across single repositories and bounded local multi-repository waves while offloading repetitive parsing, parallel registry probing, polyglot dynamic runtime switching, cohesive Tier-1 manifest bumping & auto-recovery (minor ladder + batch bisect), public Track D codemods, sealing, auditing, `P12` mutation checks, and packaging from LLM tokens into deterministic local checks.

---

## 6 Key Highlights for Engineering & Security Leadership

| Leadership Pillar | Concrete Outcome |
| :--- | :--- |
| **1. Minimal-Impact Fixes for Legacy Apps (`GR-005`)** | Strictly caps changes to `<= 5` non-test files and `<= 150` net lines per CVE with **zero unsolicited MVC refactoring**. Resolves multi-level Maven `<parent>` POM chains safely — never detaching corporate/grandparent POMs and blocking incompatible JDK/Jakarta jumps on legacy Spring Boot `2.x`. |
| **2. Mandatory Real Build & Test Proof (`STOP-003`)** | Never trusts static manifest edits or syntax checks (`0` tests run is hard-blocked). Runs **real native builds & full test suites** across 9 ecosystems with generous `20m+` timeouts, saves isolated per-tier build logs, and shell-blocks test-skip shortcuts (`-DskipTests`, `-Dmaven.test.skip`, `--no-verify`). |
| **3. High-Confidence Context-Backed Tests (`GR-010v2`)** | **Zero static templates.** AI synthesizes repo-specific tests grounded in exact `±12`-line call sites, return-value contracts, and major-upgrade failure modes (keeping the upgraded FOSS library 100% real while mocking only external I/O), verified deterministically by `lite-gate.mjs` for **6-tag developer rationale comments**, `P12` call-site mutant kills, and SHA-256 baseline sealing (`GR-002`). |
| **4. Internal-First Governance & Zero External-Fix Leakage** | Queries internal Sonatype IQ first (REST API → automatic live `clm-maven-plugin:evaluate` / `nexus-iq-cli` fallback) and treats internal Nexus as golden source (Confluence = SOP only). Rejects `< 3`-month EOL versions (`GR-009`), honors `npm --ignore-scripts` + 72h cooldown (KEV bypass), and **ONLY records** external upstream fix versions + clickable URLs when no internal fix exists — **never applying unapproved external versions**. |
| **5. Developer-Ready 3-Tier + Separate External Delivery (`/workspace/{repoSlug}`)** | Automatically separates remediation into **Tier 1 (Quick Wins — ship immediately)**, **Tier 2 (Major Upgrades — cumulative `T1+D` + retired-method fixes)**, **Tier 3 (No-Fix/EOL — `T1` only, strictly excluding `T2`, paused for human sign-off under `GR-008`)**, plus strictly record-only **`quick-wins-external/`** and **`track-D-external/`** folders, with **table-format structured change explanations in every report & `PR_DESCRIPTION.md`**, separate build logs, verified archive cleanup (no `archive.sha256` sidecar), and a fresh read-only **60-second `EXECUTIVE_REVIEW_BRIEF.md`**. |
| **6. Computation-First Efficiency With Zero Ops Overhead** | Offloads 1-pass multi-CVE scanning, N-level Maven parent analysis, parallel multi-Nexus triage, cached polyglot runtime auto-switching, cohesive Maven family pinning, 0-token Tier-1 auto-recovery (minor ladder + batch bisect), public Track D codemods, SHA-256 sealing, test auditing, `P12` mutation checks, sanitized 2-stage streaming builds (`< 2s` 403 abort + adaptive timeouts), bounded Parent-POM-first local multi-repo waves, and 3-tier archive packaging to 8 zero-dependency Node.js scripts — slashing LLM token spend while deploying in 2 minutes across OpenCode v1 & v2 with zero servers to maintain. |

---

## Operating Profile & Transparent Design Scope

This repository is intentionally engineered as a **lightweight, zero-infrastructure developer & squad toolkit**:

| Dimension | Design Profile |
| :--- | :--- |
| **Deployment Time** | **2 minutes** (`git clone` + copy to OpenCode config; requires only OpenCode + Node.js `>= 20`) |
| **Execution Model** | **Single-repo interactive OR bounded local multi-repo Parent-POM-first waves** (`lite-batch.mjs --concurrency 2..4` sharing a single-flight Nexus cache; zero background daemon or database) |
| **Engineering & Audit Rigor** | **15 / 15 Architecture Principles enforced** across 9+ ecosystems (Maven, Gradle, Node, Python, Go, .NET, Rust, Ruby, PHP) including SOTA build-speed optimization |
| **Guardrail Enforcement** | Deterministic `lite-gate.mjs` CLI checks + `opencode.json` shell denies + independent read-only `@foss-review-summarizer` + 2-command human pre-merge sign-off |
| **Deliverables** | Per-repo isolated 3-tier PR bundles (`/workspace/{repoSlug}`), separate per-tier build logs, Markdown + CSV CVE breakdowns, verified compressed archives, and 1-page `EXECUTIVE_REVIEW_BRIEF.md` |

---

## Recommended 3-Step Team Rollout

1. **Day 1 — Pilot on 1 Application (15 Minutes):** Clone and install via [INSTALLATION.md](INSTALLATION.md), launch `opencode`, and run `/foss-preflight` followed by `/foss-run` on one non-critical service.
2. **Week 1 — Harvest Tier 1 Quick Wins:** Ship verified `tier-1-quick-wins/` PRs (dead dependency removals + EOL-safe minor/patch bumps) immediately with full `tier-1-build.log` evidence and zero behavior drift.
3. **Ongoing — Controlled Track D & Track E Governance:** Use the independent 1-page `EXECUTIVE_REVIEW_BRIEF.md` (from `/foss-review-brief`) to review Tier 2 major upgrades and prioritize internal Nexus onboarding for any Tier 3 `External Fix Version (Record-Only)` items.
