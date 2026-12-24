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

1. **PR Descriptions Always Use Table Format (Principle #13):** Every `PR_DESCRIPTION.md` (per-CVE and per-tier) MUST use GFM Markdown tables to highlight dependency/version changes, modified files, blast radius, and verification gates.
2. **SOTA SQLite Optimization (Principle #9):** Keep all SQLite schemas, `WITHOUT ROWID` materialized pointers, covering/expression/partial indexes, prepared-statement caches, and `EXPLAIN QUERY PLAN` checks clean (`harness/lib/sqlite-optimizer.mjs`).
3. **Strict IP Boundary:** Keep `packages/foss-remediator-skill/` and `packages/foss-remediator-opencode-kit/` 100% free of private Core Harness code/IP. Verify every change with:
   ```bash
   npm run build:packages
   node scripts/ip-boundary-check.mjs
   npm test
   ```
4. **SOTA Polyglot Build & Test Acceleration (Principle #15):** Optimize build/test speed across all 9 ecosystems using work avoidance (incremental builds & build caches), two-phase warmup-then-offline execution, hierarchical thread budgeting (`floor(cores / activeWorkers)`), fast-I/O scratch storage (VM-local OverlayFS/ext4 or Windows Dev Drive ReFS), and native accelerators (`mvnd`, `MAVEN_OPTS` `TieredStopAtLevel=1`, Gradle 9 `--configuration-cache --build-cache`, `pnpm`/`NODE_COMPILE_CACHE`, `uv`/`pytest-xdist`, `GOCACHE`/Go 1.25 `GOMAXPROCS`, `sccache`+`CARGO_INCREMENTAL=0`+`mold`+`cargo-nextest`, .NET `--no-restore --no-build`/MTP, `Bootsnap`/YJIT, `ParaTest`/OPcache CLI) — while **NEVER** weakening `GR-003` (zero test-skip shortcuts) or `STOP-003` (`testsExecuted >= 1`). See [`docs/research/2026-12-24-sota-polyglot-toolchain-build-optimization.md`](docs/research/2026-12-24-sota-polyglot-toolchain-build-optimization.md).
