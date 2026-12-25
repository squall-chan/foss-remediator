# Coding Agent Instructions — `foss-remediator`

## CRITICAL: Skip Incompatible Packages During Setup & Installation

This repository ships multiple platform-specific adapter packages under `packages/`. **Coding agents MUST detect the active host platform/version first and SKIP every incompatible package — NEVER install all folders under `packages/` blindly!**

> **HARD INCOMPATIBILITY RULE (OpenCode v1 vs. OpenCode v2):**
> **OpenCode v1 (`v1.19.x`) CANNOT load or execute plugins built for OpenCode v2 (`packages/opencode-foss-guardrail/`, `@opencode/plugin` `^2.5.0`)**, and **OpenCode v2 (`v2.5+`) CANNOT use the OpenCode v1 plugin (`packages/opencode-v1-foss-guardrail/`, `@opencode-ai/plugin` `^1.0.0`)**.
> - On **OpenCode v1 (`v1.19.x`)**: install **ONLY** `packages/opencode-v1-foss-guardrail` via `node scripts/install-global.mjs --target opencode-v1` (or `--target all-v1` if also using VS Code Copilot). **SKIP `packages/opencode-foss-guardrail` (OpenCode v2 ONLY) and SKIP `packages/vscode-copilot-foss-remediator` (VS Code Copilot ONLY).** Do **NOT** run `--target opencode-v2` or `--target all` on OpenCode v1!
> - On **OpenCode v2 (`v2.5+`)**: install **ONLY** `packages/opencode-foss-guardrail` via `node scripts/install-global.mjs --target opencode-v2`. **SKIP `packages/opencode-v1-foss-guardrail` (OpenCode v1 ONLY) and SKIP `packages/vscode-copilot-foss-remediator`.**
> - On **VS Code GitHub Copilot**: install **ONLY** `packages/vscode-copilot-foss-remediator` via `node scripts/install-global.mjs --target vscode-copilot`. **SKIP both `packages/opencode-foss-guardrail` and `packages/opencode-v1-foss-guardrail`.**
> - On **Claude Code / Cursor / Codex / Generic `agentskills.io` Agents**: install **ONLY** `packages/foss-remediator-skill` (`--skill-only`) and optionally call `packages/cyber-core-harness/cli.mjs`. **SKIP all OpenCode & VS Code Copilot plugin packages.**

### Package Compatibility Matrix (Check Before Installing!)

| Package Path | Compatible Host(s) | Incompatible Host(s) — MUST SKIP |
| :--- | :--- | :--- |
| `packages/opencode-v1-foss-guardrail/` | **OpenCode v1.19.x ONLY** (`@opencode-ai/plugin`, singular `plugin/`/`command/`/`agent/`, `opencode.json` `plugin[]`) | **SKIP on OpenCode v2.5+**, VS Code Copilot, Claude Code, Cursor, Codex |
| `packages/opencode-foss-guardrail/` | **OpenCode v2.5+ ONLY** (`@opencode/plugin`, plural `plugins/`/`commands/`/`agents/`) | **SKIP on OpenCode v1.19.x (incompatible plugin API!)**, VS Code Copilot, Claude Code, Cursor, Codex |
| `packages/vscode-copilot-foss-remediator/` | **VS Code GitHub Copilot ONLY** (`~/.copilot/` hooks + VS Code `mcp.json`) | **SKIP on OpenCode v1.19.x**, OpenCode v2.5+, Claude Code, Cursor, Codex |
| `packages/foss-remediator-opencode-kit/` | **Zero-Harness Standalone OpenCode Kit** (0 plugins, 0 DB; portable agents/commands/skill) | Skip when installing the full private Core Harness plugins (standalone distribution only) |
| `packages/foss-remediator-skill/` | Any `agentskills.io` coding agent (pure Markdown, 0 code) | None (universal pure-Markdown skill) |
| `packages/cyber-core-harness/` | Any host with Node.js `>= 22` (private CLI/MCP/SQLite core) | External shareable distributions (private internal core only) |

### Quick Host Check Before Running `install-global.mjs`

```bash
opencode --version   # If 1.x -> MUST use --target opencode-v1 (NEVER opencode-v2 or all!)
                     # If 2.x -> MUST use --target opencode-v2
npm run build:packages
node scripts/install-global.mjs --target opencode-v1   # For OpenCode v1.19.x
# OR
node scripts/install-global.mjs --target opencode-v2   # For OpenCode v2.5+
```

---

## Core Engineering & Repository Rules

1. **All `/workspace/{repoSlug}` Reports & PR Descriptions Always Use Table-Format Structured Explanations, No `archive.sha256` Sidecar (Principle #13):** Every Markdown report inside `/workspace/{repoSlug}` (`REPO_TIERED_REMEDIATION_GUIDE.md`, `TIER_1_QUICK_WINS_REPORT.md`, `TIER_2_TRACK_D_MAJOR_REPORT.md`, `TIER_3_TRACK_E_NOFIX_EOL_REPORT.md`, `QUICK_WINS_EXTERNAL_REPORT.md`, `TRACK_D_EXTERNAL_REPORT.md`, and every per-CVE / per-tier `PR_DESCRIPTION.md`) MUST use GFM Markdown tables to present structured explanations of every dependency/code change, affected file/call-site, rationale, blast radius, and verification gate. Verify compressed archives in-memory before deleting raw folders and do **NOT** write `archive.sha256` sidecar files.
2. **SOTA SQLite Optimization (Principle #9):** Keep all SQLite schemas, `WITHOUT ROWID` materialized pointers, covering/expression/partial indexes, prepared-statement caches, and `EXPLAIN QUERY PLAN` checks clean (`harness/lib/sqlite-optimizer.mjs`).
3. **Strict IP Boundary:** Keep `packages/foss-remediator-skill/` and `packages/foss-remediator-opencode-kit/` 100% free of private Core Harness code/IP. Verify every change with:
   ```bash
   npm run build:packages
   node scripts/ip-boundary-check.mjs
   npm test
   ```
4. **SOTA Polyglot Build, Multi-Nexus Contention-Free Parallelism & Test Acceleration (Principles #2, #15):** Optimize triage and build speed across multiple internal Nexus/Artifactory sources and all 9 ecosystems using **ecosystem URL affinity**, **per-origin bounded semaphores (`maxPerOrigin = 6`)**, **per-origin EWMA latency ranking & isolated fast-open circuit breakers**, **single-flight coalescing per `(ecosystem, packageKey)`**, **fail-safe quarantine union**, **zero-mutation per-subprocess Multi-Nexus Build Overlays** (`buildMultiNexusBuildOverlay`: winning-registry-first -> fastest-healthy-first with Maven `-Daether.enhancedLocalRepository.splitRemoteRepository=true` + ephemeral `multi-nexus-settings.xml` respecting Tier-1 user `-s` precedence, `PIP_INDEX_URL`/`PIP_EXTRA_INDEX_URL`, `npm_config_registry`, `GOPROXY=...,off`, ephemeral `multi-nexus-nuget.config`), work avoidance (incremental builds & build caches), two-phase warmup-then-offline execution, hierarchical thread budgeting (`floor(cores / activeWorkers)`), fast-I/O scratch storage (VM-local OverlayFS/ext4 or Windows Dev Drive ReFS), and native accelerators (`mvnd`, `MAVEN_OPTS` `TieredStopAtLevel=1`, Gradle 9 `--configuration-cache --build-cache`, `pnpm`/`NODE_COMPILE_CACHE`, `uv`/`pytest-xdist`, `GOCACHE`/Go 1.25 `GOMAXPROCS`, `sccache`+`CARGO_INCREMENTAL=0`+`mold`+`cargo-nextest`, .NET `--no-restore --no-build`/MTP, `Bootsnap`/YJIT, `ParaTest`/OPcache CLI) — while **NEVER** weakening `GR-003` (zero test-skip shortcuts) or `STOP-003` (`testsExecuted >= 1`). See [`docs/research/2026-12-24-sota-polyglot-toolchain-build-optimization.md`](docs/research/2026-12-24-sota-polyglot-toolchain-build-optimization.md).
5. **User-Instruction-First Internal Toolchain Setup, Polyglot Dynamic Runtime Switching, Adaptive Build Timeouts & Separate External Tiers (`quick-wins-external/`, `track-D-external/`) (Principles #2, #8, #12, #13):** Follow strict 4-tier toolchain setup precedence (`User Instructions` > `Repo Config` > `Best-Effort Internal Confluence Setup Guides & Nexus URLs` > `Host Auto-Detect`), dynamically select per-repo build runtimes across **all ecosystems** (`JDK 8/11/17/21`, `Node 16/18/20/22/24` for npm/pnpm/yarn, `Python 3.9–3.13`, `.NET 6–10`, `Go`, `Rust`, `Ruby`, `PHP` via scoped per-subprocess env + `PIVOT_SWITCH_BUILD_RUNTIME` recovery), **never** treat a single build timeout as failed (adaptively scale `1.5× -> 2.0×` up to `60m`), query external packages **ONLY** when truly no internal version meets the IQ advisory requirement, record all 8 version & URL details (`Installed`, `IQ Target Fixed`, `Latest Minor Internal`, `Latest Major Internal`, `Latest Minor External`, `Latest Major External`, `External Minor URL`, `External Major URL`) plus `triageReasoning`, and emit external-sourced fixes strictly as record-only in **two separate tiers: `quick-wins-external/` and `track-D-external/`** (plus dedicated `quick-wins-external` and `track-D-external` Excel worksheets).
