---
description: Run Phase 4/5 standalone 5-oracle verification and assemble isolated 3-tier PR-ready packages under /workspace/{repoSlug} with CVE breakdown and extreme archive cleanup.
agent: foss-orchestrator
---

Independently verify `$ARGUMENTS` across all 5 oracles and emit 3-tier PR-ready deliverables per `.opencode/skills/foss-remediator/references/standalone-manual-workflow.md`:
1. **Oracle 1 — Real Native Build & Tests (`STOP-003`):** Confirm clean build & full test pass (exit `0`, zero skip flags) with saved `tier-{1,2,3}-build.log`.
2. **Oracle 2 — Sealed Baseline Integrity (`GR-002`):** Run `sha256sum -c .foss-remediator/baseline-seal.sha256` confirming `0` modified/deleted sealed test files.
3. **Oracle 3 — Dual-Mode Exploit / Removal Proof (`P10`):** Re-run with `FOSS_VERIFY_EXPLOITS=true` (or `-Dfoss.verify.exploits=true`) / `FOSS_VERIFY_REMOVED=true` passing.
4. **Oracle 4 — Post-Fix Dependency Rescan:** Re-run dependency tree / audit / IQ scan confirming vulnerable versions are resolved or covered by OpenVEX.
5. **Oracle 5 — Blast Radius (`GR-005`):** Check `git diff --stat` confirming `<= 5` non-test files and `<= 150` net lines per CVE.
6. **Assemble `/workspace/{repoSlug}`:** Output `tier-1-quick-wins/` (with FQN | Type | Upgrade | Change table), `tier-2-track-d-major/` (`T1 + D`), `tier-3-track-e-nofix-eol/` (`T1` only, excluding `T2`), outside reports & separate build logs, `{repoSlug}-cve-breakdown.md`/`.csv`, compress cleanly (`tar.xz -9e` -> `tar.zst -22` -> `tar.gz -9`) and remove the uncompressed folder, then stop for HITL sign-off.
