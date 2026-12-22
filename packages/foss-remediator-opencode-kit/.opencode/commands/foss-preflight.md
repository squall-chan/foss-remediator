---
description: Run Phase 0 standalone pre-flight check (Git branch from main, runtime & build toolchain, Agent.md IQ/Nexus config, clean status).
agent: foss-orchestrator
---

Run Phase 0 pre-flight on `$ARGUMENTS` (default `.`) using native tools per `.opencode/skills/foss-remediator/references/standalone-manual-workflow.md`:
1. Check `git status --short` and active branch (confirm ability to branch cleanly from `main`, or `master` if legacy).
2. Detect the repository ecosystem (`pom.xml`, `build.gradle`, `package.json`, `pyproject.toml`/`requirements.txt`, `go.mod`, `*.csproj`, `Cargo.toml`) and verify native runtime & build tools (`java`/`mvnw`, `node`/`npm`, `python`/`pytest`, `go`, `dotnet`, `cargo`).
3. Inspect `Agent.md` (if present) for internal Sonatype IQ URL, internal Nexus URLs, and build instructions (never read secrets or `.env` files — `GR-004`).
4. Present a concise Pre-Flight Readiness Matrix and exact commands to fix any missing prerequisites before Phase 1.
