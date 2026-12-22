---
description: Run the complete end-to-end 6-phase standalone minimal-impact FOSS remediation workflow across the 5-agent roster without requiring any external harness.
agent: foss-orchestrator
---

Execute the complete standalone 6-phase minimal-impact FOSS remediation workflow on `$ARGUMENTS` following `.opencode/skills/foss-remediator/SKILL.md` and `references/standalone-manual-workflow.md`:
1. **Phase 0 (Pre-Flight):** Verify toolchain, read `Agent.md` (zero secret reads — `GR-004`), and create a fresh `foss-remediate/<timestamp>` branch from `main`.
2. **Phase 1 (Triage):** Delegate to read-only **`@foss-remediation-architect`** to map dependencies (Parent/BOM first), check internal IQ/Nexus or OSV/NVD/KEV/EPSS + `endoflife.date` (`>= 3m` EOL, `GR-009`), verify reachability fail-closed via `rg`, and assign Tracks A–E.
3. **Phase 1.5 & 2 (Context-Backed LLM Tests & Lock):** Delegate to **`@foss-test-architect`** to synthesize repo-specific `P1`–`P12` tests with 6-tag developer comments (NEVER static templates — `GR-010v2`), pass baseline tests, prove `P12` call-site mutant sensitivity (and revert cleanly), and SHA-256 seal baseline tests (`GR-001`, `GR-002`).
4. **Phase 3 & 4 (Checkpointed Remediation & Real Builds):** Delegate to **`@foss-remediator`** to execute `Tier 1 -> Tier 2 -> Tier 3` in order (`GR-005`), run real native builds with generous timeouts (`STOP-003`), pivot dynamically with `@foss-remediation-architect` on build failures (max 3 attempts before rollback), and verify all 5 oracles.
5. **Phase 5 & 6 (3-Tier Delivery, Review Brief & HITL Stop):** Assemble `/workspace/{repoSlug}` 3-tier bundles (`T1`, `T2 = T1+D`, `T3 = T1+E` excluding `T2`), CVE breakdown, and compressed archive; delegate to read-only **`@foss-review-summarizer`** for a 1-page `EXECUTIVE_REVIEW_BRIEF.md` on Track D/E, recovered builds, or `blastScore > 4`; stop for human PR & CAB sign-off.
