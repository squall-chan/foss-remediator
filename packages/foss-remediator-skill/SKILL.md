---
name: foss-remediator
description: Pure-Markdown external agentskills.io skill for polyglot minimal-impact FOSS vulnerability remediation. Equips onto the private Cyber Core Harness (or standalone coding agents) for zero-CVE-input daily build-time Sonatype IQ discovery, 5-track SemVer minor-first >=3m EOL routing, mock-isolated confidence tests, SQLite WAL daily snapshots, and HKMA compliance reports.
cyber_task: foss-remediation
version: 3.0.0
guardrails: GR-001,GR-002,GR-003,GR-004,GR-005,GR-007,GR-008,GR-009,GR-010v2,STOP-003
---

# FOSS Vulnerability Remediator (Thin Pure-Markdown External Agent Skill)

This skill is distributed as a **thin, 100% pure-Markdown layer (`SKILL.md` + `references/*.md` — ZERO executable code and ZERO proprietary core intelligence bundled)** following the `agentskills.io` standard. It is safe to share externally without exposing the private **Cyber Core Harness (`@hkbank/cyber-core-harness`, `private: true`)**, where proprietary cross-repo intelligence, policy orchestration, and execution resilience run opaquely server-side. It requires **zero files inside target application repositories**—all state and review reports are isolated under `<targetRepo>/.foss-remediator/`.

> **Enterprise Governance Note:** Text instructions in `SKILL.md` are probabilistic. For **hard deterministic enforcement** of guardrails `GR-001`..`GR-009` (blocking manifest edits before baseline lock, preventing tampering with sealed tests, blocking `-DskipTests` and secret reads, rejecting `< 3`-month EOL versions, and writing a tamper-evident JSONL audit log), pair this skill with the global OpenCode v2 plugin **`@hkbank/opencode-foss-guardrail`** (plus CI PR gates).

## Core Engineering Principles

1. **Internal Sonatype IQ Server-First Intel Triage + Multi-Nexus Reconciliation:** Perform CVE discovery and fix triage **inside your internal Sonatype IQ Server first** (reading build-time IQ remediation versions and querying the internal Sonatype IQ Component Remediation API v2 -> `INTERNAL_SONATYPE_IQ_VERIFIED`, requiring **0 outbound internet calls**). Fall back to external reliable sources (`advisory-lookup`: OSV.dev, NVD, CISA KEV, FIRST EPSS) only if internal Sonatype IQ is unreachable (`> 10s`) or has no fix for a CVE. Then compare candidate fixes against available (non-quarantined) versions in internal Nexus (`nexus-check`) before selecting a version.
2. **SemVer Minor-First Quick Wins -> Major + Complementary Tests -> No-Fix + Seam Tests (Never Stop Midway):** Apply minor/patch quick wins and unused removals first with best effort (even when internal Nexus quarantines older libraries), then produce full major-upgrade analysis + complementary confidence tests (`>= 80%`), then full no-fix 5-option proposals + complementary seam tests (`GR-008`). Never abort midway on a build or quarantine error.
3. **NEVER Static-Only Verification — Mandatory Best-Effort Build With Evidence & Live Progress Logs:** Always execute real native builds and tests (`verifyBuild = true` by default) to verify every remediated application with concrete exit-code and log-file evidence (`STOP-003` flags static-only runs; unverified/failed builds are never marked `prReady`). Always emit `HUMAN_REVIEW_REPORT.md`, per-CVE `DEEP_DIVE.md`, and `EXECUTIVE_PORTFOLIO_SUMMARY.md` regardless of build outcome, explicitly documenting `buildStatus`, `buildVerified`, and log paths. Parallel runs stream real-time worker milestones and periodic `[ALIVE]` heartbeats to `stderr` and `<outDir>/portfolio-run.log`.
4. **Minimal Impact Only (No Big-Bang Refactoring):** Never refactor naive MVC into Hexagonal/DDD inside a vulnerability patch. Keep edits strictly localized (`<= 5` non-test files, `<= 150` net lines) and reject imminent-EOL branches (`< 3` months remaining OSS support, `GR-009`).
5. **Context-Efficient Structural Source Map, Junior-Friendly Clarity & Zero-Polling Execution:** Index once into `.foss-remediator/repo-map.json`, query bounded dependency slices (`<= 1,500` tokens), write every report with a plain-English junior walkthrough + developer glossary, persist every Sonatype IQ report URL + per-app breakdown in SQLite (`foss_query app-breakdown` / `v_latest_app_vulnerability_breakdown`), export permanent per-Git-repo evidence package bundles (`evidence-bundles/<repoSlug>/`), and **never poll in a loop mid-run** — rely on push webhooks (`--notify-webhook`) and the atomic `RUN_COMPLETE.json` sentinel!
6. **NEVER Static Test Templates — Mandatory Context-Backed LLM Test Synthesis, Structured Developer Comments & Hard CI Behavioral-Parity Gate (`GR-010v2`):** Test case generation can **NEVER** use static boilerplate templates (`--write-scaffold` / `action: "scaffold"` is blocked). Every test MUST be synthesized by an LLM fed with exact original repository code snippets (invoked methods, arguments/options, and downstream **return-value usage**), full CVE report context, library-specific major-upgrade failure modes, and the **12 Industry SOTA Testing Design Principles (`P1`–`P12`)**. Every synthesized test MUST carry **structured developer rationale comments** (`CVE`, `Call-Site`, `Return-Contract`, `Failure-Mode`, `Principles`, `Rationale`) explaining how the test relates to the repo and *why* it guards the upgrade, enforced before merge by `cli.mjs ci-gate` (`CI-GATE-01`..`CI-GATE-08`, exiting `2` on behavioral drift).

## Standard 6-Phase Remediation Workflow

Run via the installed private **Cyber Core Harness CLI** (`<cyber-core-harness>/cli.mjs`, or `$CYBER_HARNESS_CLI`) or via pinned OpenCode v2 / MCP tools (`foss_*`):

- **v3 Org-Wide Daily Run (Zero CVE IDs in Input — Internal Sonatype IQ Discovery/Triage + Configurable Mounted SQLite WAL Ledger):**
  ```bash
  # Reads ONLY (git_repo_url, application_id), resolves internal Sonatype IQ Server URL from Agent.md,
  # runs the resilient 5-lane pipeline, pushes Slack/Teams/Feishu completion notifications (NO polling needed!),
  # exports permanent per-Git-repo evidence package bundles (surviving --prune-workspaces),
  # supports crash-safe --resume, and persists 100% structured scan data to the mounted SQLite DB!
  node <cyber-core-harness>/cli.mjs daily-run \
    --catalog org-repos.csv \
    --db-path /mnt/cyber-data/foss-ledger.sqlite \
    --data-dir /mnt/cyber-data \
    --post-scan-iq \
    --notify-webhook "$FOSS_NOTIFY_WEBHOOK_URL" \
    --no-heartbeat \
    --prune-workspaces [--resume] [--app-timeout-ms 600000] [--max-app-retries 2]

  # External apps / agents query per-app breakdowns, latest findings, per-repo evidence bundles, daily diffs, and trends (read-only)
  node <cyber-core-harness>/cli.mjs query app-breakdown --db-path /mnt/cyber-data/foss-ledger.sqlite [--app-id <app-id>] [--format markdown]
  node <cyber-core-harness>/cli.mjs query latest-by-app --db-path /mnt/cyber-data/foss-ledger.sqlite
  node <cyber-core-harness>/cli.mjs query repo-bundles --db-path /mnt/cyber-data/foss-ledger.sqlite
  node <cyber-core-harness>/cli.mjs query daily-diff --db-path /mnt/cyber-data/foss-ledger.sqlite
  node <cyber-core-harness>/cli.mjs query trend --db-path /mnt/cyber-data/foss-ledger.sqlite --days 30
  node <cyber-core-harness>/cli.mjs query search-cve --cve CVE-2022-42889 --db-path /mnt/cyber-data/foss-ledger.sqlite
  ```

0. **Phase 0A — Restricted Environment Pre-Flight & SDLC / Confluence Context Alignment (Run First):**
   ```bash
   node <cyber-core-harness>/cli.mjs preflight --target <repoDir>
   node <cyber-core-harness>/cli.mjs sdlc-context --target <repoDir> [--fetch-confluence]
   ```
   Verifies the target application runtime, local dependency cache, and corporate proxy/mirror readiness (`.foss-remediator/ENV_PREPARATION_GUIDE.md`), and reads any `Agent.md` / `AGENTS.md` / `.github/copilot-instructions.md` to discover your **internal Sonatype IQ Server URL** and **Confluence SDLC policy links** (connecting via env/Vault credentials only — never plaintext in `Agent.md`) so branch naming, Jira/CAB tickets, and merge gates align with bank SDLC processes.

1. **Phase 0B — Enterprise Portfolio Parallel Execution, Retry & Standalone Aggregation:**
   ```bash
   # Trigger parallel divide-and-conquer runs across all applications in the CSV (persists <outDir>/app-results/*.json)
   node <cyber-core-harness>/cli.mjs portfolio-run --csv <inventory.csv> --out-dir .foss-remediator/portfolio --concurrency auto [--no-aggregate]

   # If any application failed mid-run, retry ONLY failed app(s) without re-running completed apps
   node <cyber-core-harness>/cli.mjs portfolio-retry --csv <inventory.csv> --out-dir .foss-remediator/portfolio --concurrency auto

   # Run aggregation separately at any time to regenerate EXECUTIVE_PORTFOLIO_SUMMARY.md and append trend history
   node <cyber-core-harness>/cli.mjs portfolio-aggregate --out-dir .foss-remediator/portfolio
   ```
   - **Nexus Firewall Quarantined Baseline Recovery:** If internal Nexus Firewall already quarantined a vulnerable baseline artifact (`403 Forbidden` / `quarantined`), run `cli.mjs record-quarantine --target <repoDir> --cve <CVE-ID> --log <error-log> --seal <existing-tests>` so Quick Wins (Tracks B/C) can unblock safely while sealing existing tests (`GR-002`) and Scrutiny items (Tracks D/E) escalate cleanly with static impact & seam test plans (`GR-007`/`GR-008`).
2. **Phase 1 — Source Map, Reachability & 5-Track Routing:**
   ```bash
   node <cyber-core-harness>/cli.mjs triage --target <repoDir> --csv <ci-scan-report.csv> --min-eol-months 3
   ```
   - **Track A (`OPENVEX_NOT_AFFECTED`):** Unreachable vulnerable symbol → emit OpenVEX v0.2.0 (`vex`), 0 code edits.
   - **Track B (`DEAD_DEPENDENCY_REMOVAL`):** 0 code refs & 0 transitive dependents → lock baseline & remove.
   - **Track C (`MINOR_OR_PATCH_UPGRADE`):** Same-major EOL-safe fix (`>= 3m`) → lock baseline, upgrade, verify.
   - **Track D (`MAJOR_UPGRADE_DEEP_DIVE`):** Major jump required → run Phase 1.5 `impact` + `gen-tests` first.
   - **Track E (`NO_FIX_REMEDIATION_PLAN`):** No upstream fix / all fixes `< 3m` EOL → run `impact` + `gen-tests`, pause at `PROPOSAL_READY` for Architect/AppSec sign-off.
3. **Phase 1.5 — Deep Impact Analysis & Context-Backed LLM Test Synthesis (Tracks D & E — NEVER Static Templates):**
   ```bash
   node <cyber-core-harness>/cli.mjs impact --target <repoDir> --cve <CVE-ID>
   node <cyber-core-harness>/cli.mjs test-context --target <repoDir> --cve <CVE-ID>
   # Synthesize 100% repo-specific tests via LLM with 6-tag structured developer comments
   # (CVE, Call-Site, Return-Contract, Failure-Mode, Principles, Rationale) — NEVER static templates!
   node <cyber-core-harness>/cli.mjs gen-tests --target <repoDir> --cve <CVE-ID> --require-structured-comments
   ```
4. **Phase 2 — Baseline Characterization Lock:**
   Run LLM-synthesized & existing tests against the unmodified baseline (`characterize`), verify call-site-scoped confidence (`>= 80%`), zero static templates (`GR-010v2`), and `P12` call-site mutation kill (`>= 1`), then SHA-256 seal baseline test files before modifying any manifest or source file.
5. **Phase 3 & 4 — Minimal-Impact Remediation, 4-Oracle Verification & Hard CI Behavioral-Parity Gate:**
   Apply the smallest possible version bump / call-site update (`remediate`), run clean build + tests + offline exploit/removal proof (`verify`), run read-only SCA rescan (`rescan`), and verify behavioral parity via `cli.mjs ci-gate --target <repoDir> --min-confidence 80 --run-build --run-mutation --require-golden-master --require-structured-comments`.
6. **Phase 5 — Evidence Bundles & Consolidated Human Review Report:**
   ```bash
   node <cyber-core-harness>/cli.mjs evidence --target <repoDir> --cve <CVE-ID> --summary "<concise rationale>"
   node <cyber-core-harness>/cli.mjs review-report --target <repoDir> --test-summary "<test oracle summary>"
   ```
   Present `.foss-remediator/evidence/HUMAN_REVIEW_REPORT.md` plus per-CVE proposals and PR descriptions for Architect, AppSec, and CAB HITL sign-off.

## Multi-Application Portfolio, Internal IQ Intel & Adaptive Wave Parallelism

Follow this 3-step efficiency & safety principle:
1. **Internal Sonatype IQ-First Triage → Multi-Nexus Reconciliation (Targeted External Fallback):**
   - Triage remediation versions **inside your internal Sonatype IQ Server first** (Component Remediation API v2 -> `INTERNAL_SONATYPE_IQ_VERIFIED`, zero outbound internet needed), falling back in parallel to external reliable sources (**OSV.dev**, **NVD**, **CISA KEV**, **FIRST EPSS**) only if IQ is unreachable (`> 10s`) or lacks fix versions.
   - Reconcile fixes concurrently against **all available Nexus / Artifactory registries** (supports multiple internal Nexus instances via `--nexus-urls <u1,u2>` / `NEXUS_URLS`).
2. **Default `main` Branch Checkout + CPU/Memory Adaptive Parallelism (DAG Waves When Parent BOMs Exist):**
   - Always check out and build from the **`main`** branch by default (`--base-branch main`, falling back cleanly only if a legacy repo has no `main` or specifies a CSV `branch`), isolating edits on `foss-remediate/<runId>`.
   - Run **`portfolio-plan`** first before dispatching parallel subagents (defaults to `--concurrency auto`, maximizing safe concurrency from live CPU cores & free memory headroom):
     ```bash
     node <cyber-core-harness>/cli.mjs portfolio-plan --csv <intake.csv> --repo-map <repo-map.json> --concurrency auto
     ```
   - If **no Parent BOM dependencies** exist (`PARALLEL_SINGLE_WAVE`), run all applications in full parallel immediately up to live CPU/memory headroom.
   - If **Parent BOM / shared library dependencies** exist (`ADAPTIVE_DAG_WAVES`), dispatch wave-by-wave (or use `portfolio-run`, which handles waves + live CPU/memory + AIMD concurrency automatically): **Wave 0** runs upstream Parent BOMs **and** unrelated independent apps concurrently; **Wave 1+** runs downstream consumers after Wave 0 with live outcome propagation.
   - Scale concurrency eagerly from live CPU/memory headroom (reserving only **10%** CPU/RAM by default, min `512 MB`, up to `64` workers, sizing `256 MB` static / `768 MB` Node-Python / `1,536 MB` JVM build workers with heterogeneous mixed-polyglot RAM bin-packing; configurable via `--reserve-ratio` / `FOSS_RESERVE_RATIO`), throttling down only if free RAM drops below reserve or workers hit Nexus `429`/5xx errors, and restoring immediately when RAM clears or ramping rapidly back up on healthy completions.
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
- [references/testing-principles-and-confidence.md](references/testing-principles-and-confidence.md) — Zero Static Templates, 12 Industry SOTA Testing Design Principles (`P1`–`P12`), 6-tag structured developer rationale comments, call-site-scoped confidence scoring, and 8-check CI behavioral-parity gate.
- [references/hkma-governance-and-blast-radius.md](references/hkma-governance-and-blast-radius.md) — HKMA SPM TM-G-1 / C-RAF compliance mapping, structural blast score formula, FMEA, and deterministic guardrails `GR-001`..`GR-009`.
