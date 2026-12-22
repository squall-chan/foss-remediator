---
description: Run Phase 1 standalone dependency discovery, fail-closed reachability grep, IQ/OSV + >=3m EOL check, and 5-track routing (Tracks A-E).
agent: foss-orchestrator
---

Delegate Phase 1 triage on `$ARGUMENTS` to read-only **`@foss-remediation-architect`** following `.opencode/skills/foss-remediator/references/standalone-manual-workflow.md` and `references/remediation-tracks-and-eol.md`:
1. Inspect the full dependency tree (`./mvnw dependency:tree`, `npm ls --all`, `pip list`, `go list -m all`, `dotnet list package --include-transitive`, `cargo tree`), prioritizing `<parent>` / imported BOMs first.
2. Discover CVEs from internal Sonatype IQ (if configured in `Agent.md`), a user-provided SCA CSV/JSON report, or native audit + OSV.dev / NVD / CISA KEV / FIRST EPSS.
3. Run targeted `rg` / `grep` reachability checks across source and runtime configs (`*.xml`, `*.yml`, `*.properties`, `META-INF/services/*`) — fail closed on uncertainty.
4. Check internal Nexus (if configured) and `endoflife.date` to reject any candidate version with `< 3` months remaining OSS EOL (`GR-009`).
5. Return a prioritized table routing every CVE into **Tier 1 Quick Wins** (Tracks A/B/C) vs. **Tier 2 Track D Major** (`GR-007`) vs. **Tier 3 Track E No-Fix/EOL** (`GR-008`).
