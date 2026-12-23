---
description: Run Phase 1 standalone triage using lite-scan.mjs + lite-triage.mjs (multi-level Maven effective-pom, IQ REST->CLM fallback, Nexus golden source, strict record-only external fix URL, 5-layer fail-closed reachability, SSVC + >=3m EOL).
agent: foss-orchestrator
---

Delegate Phase 1 triage on `$ARGUMENTS` to read-only **`@foss-remediation-architect`** using the built-in CLI helpers and `references/standalone-manual-workflow.md`:
1. Run `node .opencode/skills/foss-remediator/scripts/lite-scan.mjs --repo . --package <pkg> --symbols <syms> --out .foss-remediator/scan.json`; if `parentInfo.needsEffectivePom === true` (multi-level corporate `<parent>` or imported BOMs), ALSO run `./mvnw dependency:tree` and `./mvnw help:effective-pom -Doutput=.foss-remediator/effective-pom.xml` (backfill `managed` versions; never detach corporate/grandparent POMs; fail closed to Rank-1 `<dependencyManagement>` on opaque/unresolved parents).
2. Discover CVEs via **internal Sonatype IQ REST API v2 first** (if configured in `Agent.md`), **automatically falling back to `clm-maven-plugin:evaluate` (Maven) or `nexus-iq-cli` (non-Maven)** whenever REST fails/misses.
3. Run `node .opencode/skills/foss-remediator/scripts/lite-triage.mjs --input <iq-json-or-csv> --ecosystem <eco> --scan-json .foss-remediator/scan.json [--nexus-url <url>] --out .foss-remediator/triage.json` to preserve every same-major minor fix in **Tier 1 Quick Wins**, enforce internal Nexus golden source + `>= 3m` OSS EOL (`GR-009`) + 72h cooldown (KEV bypass), and **strictly record-only external fix version + clickable URL ONLY when no internal fix exists (never applied, never fabricated)**.
4. Complete **5-layer fail-closed reachability** combining `lite-scan.mjs` Layers 1–3 hits with cross-file `rg` + `jdeps`/`govulncheck` if installed — failing closed on dynamic loaders, reflection, auto-config, or unverified KEV/deserialization.
5. Return a CISA SSVC-prioritized table routing every CVE into **Tier 1 Quick Wins** (Tracks A/B/C), **Tier 2 Track D Major** (`GR-007`), or **Tier 3 Track E No-Fix/EOL** (`GR-008`, including Corporate Parent escalation XML patches where applicable).
