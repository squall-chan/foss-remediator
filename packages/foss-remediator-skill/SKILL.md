---
name: foss-remediator
description: Polyglot minimal-impact FOSS vulnerability remediator for banking & enterprise repos. Ingests CI SAST/SCA CSV (github_url, cve_id) or SCA JSON, builds token-bounded source maps, routes CVEs across 5 tracks (OpenVEX, dead removal, SemVer minor-first >=3m EOL, major upgrade deep-dive, no-fix 5-option plan), generates principle-backed confidence test suites, and emits architect-grade blast radius, code-path, FMEA, and HKMA compliance human-review reports.
---

# FOSS Vulnerability Remediator (Portable Agent Skill)

This skill packages the **polyglot FOSS remediation workflow and zero-dependency Node ESM engine** following the `agentskills.io` standard. It requires **zero files inside the target application repository**—all state and review reports are isolated under `<targetRepo>/.foss-remediator/`.

> **Enterprise Governance Note:** Text instructions in `SKILL.md` are probabilistic. For **hard deterministic enforcement** of guardrails `GR-001`..`GR-009` (blocking manifest edits before baseline lock, preventing tampering with sealed tests, blocking `-DskipTests` and secret reads, rejecting `< 3`-month EOL versions, and writing a tamper-evident JSONL audit log), pair this skill with the global OpenCode v2 plugin **`@hkbank/opencode-foss-guardrail`** (plus CI PR gates).

## Core Engineering Principles

1. **Reliable External Source First + Best-Effort Nexus Comparison:** Always look up known fixes from reliable external sources (`advisory-lookup`: OSV.dev, NVD, Sonatype IQ, catalog) first, then compare against available (non-quarantined) versions in internal Nexus (`nexus-check`) before selecting a version.
2. **SemVer Minor-First Quick Wins -> Major + Complementary Tests -> No-Fix + Seam Tests (Never Stop Midway):** Apply minor/patch quick wins and unused removals first with best effort (even when internal Nexus quarantines older libraries), then produce full major-upgrade analysis + complementary confidence tests (`>= 80%`), then full no-fix 5-option proposals + complementary seam tests (`GR-008`). Never abort midway on a build or quarantine error.
3. **NEVER Static-Only Verification — Mandatory Best-Effort Build With Evidence & Live Progress Logs:** Always execute real native builds and tests (`verifyBuild = true` by default) to verify every remediated application with concrete exit-code and log-file evidence (`STOP-003` flags static-only runs; unverified/failed builds are never marked `prReady`). Always emit `HUMAN_REVIEW_REPORT.md`, per-CVE `DEEP_DIVE.md`, and `EXECUTIVE_PORTFOLIO_SUMMARY.md` regardless of build outcome, explicitly documenting `buildStatus`, `buildVerified`, and log paths. Parallel runs stream real-time worker milestones and periodic `[ALIVE]` heartbeats to `stderr` and `<outDir>/portfolio-run.log`.
4. **Minimal Impact Only (No Big-Bang Refactoring):** Never refactor naive MVC into Hexagonal/DDD inside a vulnerability patch. Keep edits strictly localized (`<= 5` non-test files, `<= 150` net lines) and reject imminent-EOL branches (`< 3` months remaining OSS support, `GR-009`).
5. **Context-Efficient Structural Source Map & Architecture Transparency:** Index once into `.foss-remediator/repo-map.json`, query bounded dependency slices (`<= 1,500` tokens), and explain **Blast Radius**, **Code Paths**, **FMEA**, **Advisory vs. Nexus Comparison**, **Confidence Dimensions**, and **Residual Blind Spots**.

## Standard 6-Phase Remediation Workflow

Run via the bundled standalone CLI (`scripts/cli.mjs` relative to this skill directory) or via pinned OpenCode v2 / MCP tools (`foss_*`):

0. **Phase 0A — Restricted Environment Pre-Flight & SDLC / Confluence Context Alignment (Run First):**
   ```bash
   node <skill-dir>/scripts/cli.mjs preflight --target <repoDir>
   node <skill-dir>/scripts/cli.mjs sdlc-context --target <repoDir> [--fetch-confluence]
   ```
   Verifies the target application runtime, local dependency cache, and corporate proxy/mirror readiness (`.foss-remediator/ENV_PREPARATION_GUIDE.md`), and reads any `Agent.md` / `AGENTS.md` / `.github/copilot-instructions.md` to discover internal **Confluence SDLC policy links** (connecting via `CONFLUENCE_PAT`, Confluence MCP server, or `CONFLUENCE_CACHE_DIR` / `--confluence-map`) so branch naming, Jira/CAB tickets, and merge gates align with bank SDLC processes.

1. **Phase 0B — Enterprise Portfolio Parallel Execution, Retry & Standalone Aggregation:**
   ```bash
   # Trigger parallel divide-and-conquer runs across all applications in the CSV (persists <outDir>/app-results/*.json)
   node <skill-dir>/scripts/cli.mjs portfolio-run --csv <inventory.csv> --out-dir .foss-remediator/portfolio --concurrency 4 [--no-aggregate]

   # If any application failed mid-run, retry ONLY failed app(s) without re-running completed apps
   node <skill-dir>/scripts/cli.mjs portfolio-retry --csv <inventory.csv> --out-dir .foss-remediator/portfolio --concurrency 4

   # Run aggregation separately at any time to regenerate EXECUTIVE_PORTFOLIO_SUMMARY.md and append trend history
   node <skill-dir>/scripts/cli.mjs portfolio-aggregate --out-dir .foss-remediator/portfolio
   ```
   - **Nexus Firewall Quarantined Baseline Recovery:** If internal Nexus Firewall already quarantined a vulnerable baseline artifact (`403 Forbidden` / `quarantined`), run `cli.mjs record-quarantine --target <repoDir> --cve <CVE-ID> --log <error-log> --seal <existing-tests>` so Quick Wins (Tracks B/C) can unblock safely while sealing existing tests (`GR-002`) and Scrutiny items (Tracks D/E) escalate cleanly with static impact & seam test plans (`GR-007`/`GR-008`).
2. **Phase 1 — Source Map, Reachability & 5-Track Routing:**
   ```bash
   node <skill-dir>/scripts/cli.mjs triage --target <repoDir> --csv <ci-scan-report.csv> --min-eol-months 3
   ```
   - **Track A (`OPENVEX_NOT_AFFECTED`):** Unreachable vulnerable symbol → emit OpenVEX v0.2.0 (`vex`), 0 code edits.
   - **Track B (`DEAD_DEPENDENCY_REMOVAL`):** 0 code refs & 0 transitive dependents → lock baseline & remove.
   - **Track C (`MINOR_OR_PATCH_UPGRADE`):** Same-major EOL-safe fix (`>= 3m`) → lock baseline, upgrade, verify.
   - **Track D (`MAJOR_UPGRADE_DEEP_DIVE`):** Major jump required → run Phase 1.5 `impact` + `gen-tests` first.
   - **Track E (`NO_FIX_REMEDIATION_PLAN`):** No upstream fix / all fixes `< 3m` EOL → run `impact` + `gen-tests`, pause at `PROPOSAL_READY` for Architect/AppSec sign-off.
3. **Phase 1.5 — Deep Impact Analysis & Confidence Test Generation (Tracks D & E):**
   ```bash
   node <skill-dir>/scripts/cli.mjs impact --target <repoDir> --cve <CVE-ID>
   node <skill-dir>/scripts/cli.mjs gen-tests --target <repoDir> --cve <CVE-ID> --write-scaffold
   ```
4. **Phase 2 — Baseline Characterization Lock:**
   Run generated & existing tests against the unmodified baseline (`characterize`) and seal baseline test files before modifying any manifest or source file.
5. **Phase 3 & 4 — Minimal-Impact Remediation & 4-Oracle Verification:**
   Apply the smallest possible version bump / call-site update (`remediate`), run clean build + tests + offline exploit/removal proof (`verify`), and run read-only SCA rescan (`rescan`).
6. **Phase 5 — Evidence Bundles & Consolidated Human Review Report:**
   ```bash
   node <skill-dir>/scripts/cli.mjs evidence --target <repoDir> --cve <CVE-ID> --summary "<concise rationale>"
   node <skill-dir>/scripts/cli.mjs review-report --target <repoDir> --test-summary "<test oracle summary>"
   ```
   Present `.foss-remediator/evidence/HUMAN_REVIEW_REPORT.md` plus per-CVE proposals and PR descriptions for Architect, AppSec, and CAB HITL sign-off.

## Multi-Application Portfolio, Parallel Intel & Adaptive Wave Parallelism

Follow this 3-step efficiency & safety principle:
1. **Parallel External Reliable Search First → Multi-Nexus Triage:**
   - Query reliable external CVE fix sources (**OSV.dev**, **NVD**, **CISA KEV**, **FIRST EPSS**) **in parallel** (deduplicated across CVEs/apps) for efficiency (and auto-failover within 10s whenever Sonatype IQ is unreachable).
   - Triage those fixes concurrently against **all available Nexus / Artifactory registries** (supports multiple internal Nexus instances via `--nexus-urls <u1,u2>` / `NEXUS_URLS`).
2. **Default `main` Branch Checkout + CPU/Memory Adaptive Parallelism (DAG Waves When Parent BOMs Exist):**
   - Always check out and build from the **`main`** branch by default (`--base-branch main`, falling back cleanly only if a legacy repo has no `main` or specifies a CSV `branch`), isolating edits on `foss-remediate/<runId>`.
   - Run **`portfolio-plan`** first before dispatching parallel subagents (defaults to `--concurrency auto`, maximizing safe concurrency from live CPU cores & free memory headroom):
     ```bash
     node <skill-dir>/scripts/cli.mjs portfolio-plan --csv <intake.csv> --repo-map <repo-map.json> --concurrency auto
     ```
   - If **no Parent BOM dependencies** exist (`PARALLEL_SINGLE_WAVE`), run all applications in full parallel immediately up to live CPU/memory headroom.
   - If **Parent BOM / shared library dependencies** exist (`ADAPTIVE_DAG_WAVES`), dispatch wave-by-wave (or use `portfolio-run`, which handles waves + live CPU/memory + AIMD concurrency automatically): **Wave 0** runs upstream Parent BOMs **and** unrelated independent apps concurrently; **Wave 1+** runs downstream consumers after Wave 0 with live outcome propagation.
   - Scale concurrency dynamically from live CPU/memory headroom (reserving `>= 15%` RAM / min `1 GB`, sizing `256 MB` static / `768 MB` Node-Python / `1,536 MB` JVM build workers) and throttle down if free RAM drops or workers hit Nexus `429`/5xx errors.
3. **SOTA Speed, Caching & Token-Efficiency Optimizations:**
   - **Deterministic-First Hybrid Escalation (0 LLM Tokens for Tracks A/B/C):** Run `portfolio-run` deterministically first to resolve Track A (OpenVEX), Track B (dead removal), and clean Track C (minor/patch) at 0 LLM tokens; invoke LLM coding turns only for build failures, Track D bespoke migrations, or Track D/E test refinement.
   - **Event-Driven DAG + Async Builds + Caching:** Uses non-blocking async clones/builds (Maven `-T 1C` + file-lock sync), zero-barrier ready-queue DAG scheduling with speculative pre-cloning, single-flight coalesced FIRST EPSS batch + OSV/Nexus queries, persistent TTL disk cache (`--disk-cache-dir`), bare Git mirror pool (`--mirror-dir`), **CAS unchanged-app skipping (`--cas-cache`)**, and **Shared-CVE Migration Playbooks** (`<outDir>/playbooks/`) with `OpenRewrite`/`jscodeshift`/`LibCST` codemod hints.
   - **Compact Token Discipline:** Uses enclosing-block `repo-map` slices, minified MCP/plugin JSON, Pointer-over-Payload `foss_state status` (`compact: true`), role-scoped MCP tools (`FOSS_MCP_ROLE`), and skips LLM `foss-review-summarizer` on pure Quick-Win PRs with `blastScore <= 4`.
4. **Sonatype IQ & Restricted-Sandbox Intel Resilience (Zero Hardcoded URLs):**
   - Pass `--iq-url <url>` (or `SONATYPE_IQ_URL`) whenever internal Sonatype IQ uses a custom host/port/subpath or relative CSV links.
   - If Sonatype IQ is unreachable within **10 seconds**, the origin circuit breaker trips and automatically fails over to external reliable intel (**OSV.dev**, **NVD**, **CISA KEV**, **FIRST EPSS**) + repo manifests.
   - For zero-network sandboxes, pre-fetch outside the sandbox (`cli.mjs prefetch-intel --csv <intake.csv> --out-dir .foss-intel [--iq-url <url>] [--nexus-url <url>]`) and run inside the sandbox with `--intel-dir .foss-intel --offline`.

## Progressive Disclosure References

Load these only when deeper detail is needed:
- [references/remediation-tracks-and-eol.md](references/remediation-tracks-and-eol.md) — 5-track routing matrix, SemVer minor-first algorithm, and `>= 3`-month EOL horizon math.
- [references/testing-principles-and-confidence.md](references/testing-principles-and-confidence.md) — Feathers characterization/seams, Pact wire contracts, ISTQB RBT & EP/BVA, OWASP ASVS, and 6-dimension confidence scoring.
- [references/hkma-governance-and-blast-radius.md](references/hkma-governance-and-blast-radius.md) — HKMA SPM TM-G-1 / C-RAF compliance mapping, structural blast score formula, FMEA, and deterministic guardrails `GR-001`..`GR-009`.
