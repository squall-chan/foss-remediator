---
description: Run Phase 0 standalone pre-flight check using lite-scan.mjs + native tools (Git branch from main, runtime & build toolchain, multi-level Maven parent/reactor detection, Agent.md IQ/Nexus config, supply-chain hygiene).
agent: foss-orchestrator
---

Run Phase 0 pre-flight on `$ARGUMENTS` (default `.`) using the built-in CLI helpers and native tools:
1. Check `git status --short` and active branch (confirm ability to branch cleanly from `main`, or `master` if legacy, into `foss-remediate/<timestamp>`).
2. Run `node .opencode/skills/foss-remediator/scripts/lite-scan.mjs --repo . --out .foss-remediator/scan.json` to detect ecosystem, direct dependencies, local 1–2 level Maven `<parent>`/`<modules>`, external-parent flags (`needsEffectivePom`), and `zeroTestRepoWarning` (`STOP-003`), then verify native runtime & build tools exist.
3. Inspect `Agent.md` / `AGENTS.md` (if present) for internal Sonatype IQ Server URL, internal Nexus/Artifactory URLs, Confluence architecture links, and build notes (**never read secrets, `.env`, keystores, or plaintext tokens — `GR-004`**).
4. Verify supply-chain defaults (`npm install --ignore-scripts`, 72h release-age cooldown except active CISA KEV).
5. Present a concise Pre-Flight Readiness Matrix and exact commands to fix any missing prerequisites before Phase 1.
