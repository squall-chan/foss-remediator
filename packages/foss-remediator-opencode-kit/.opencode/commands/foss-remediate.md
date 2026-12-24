---
description: Run Phase 3 checkpointed 3-tier minimal-impact remediation verified deterministically with lite-gate verify-build & check-blast (<=5 non-test files, <=150 net lines, zero external-only fixes applied) and dynamic OODA pivots.
agent: foss-remediator
---

Apply minimal-impact remediation for `$ARGUMENTS` using `lite-gate.mjs` and `references/standalone-manual-workflow.md`:
1. Confirm baseline lock via `node .opencode/skills/foss-remediator/scripts/lite-gate.mjs verify-seal --repo .` (`GR-001`, `GR-002`) and commit sealed baseline tests onto a clean `foss-baseline/<ts>` checkpoint branch before editing.
2. Apply ONLY internal EOL-safe verified fixes (**NEVER apply an `externalFixRecordOnly` version to manifests or source code!**) across strict 3-tier isolated branches (`GR-005`, `npm install --ignore-scripts` with exit check, zero Track E production edits without explicit human sign-off `GR-008`):
   - **Tier 1 (`foss-tier1/<ts>` from `foss-baseline/<ts>`):** Run `node .opencode/skills/foss-remediator/scripts/lite-remediate.mjs --repo . --triage-json .foss-remediator/triage.json` first (`0`-token deterministic Track B removals & Track C minor/patch bumps with seal gate + instant syntax rollback); for Pass 1 Maven `<parent>` / imported BOM bumps, scrub stale overrides across root + descendant `<modules>` (never detach corporate/grandparent POMs; Rank-1 DM cohesive-family pins on opaque/unresolved parents); emit Track A OpenVEX JSON via `lite-package.mjs emit-vex`.
   - **Tier 2 (`foss-tier2/<ts>` from `foss-tier1/<ts>` — Cumulative `T1 + D`):** Track D major upgrades + surgical retired-method / breaking-API call-site adaptations.
   - **Tier 3 (`foss-tier3/<ts>` from `foss-tier1/<ts>` — `T1` ONLY, Strictly EXCLUDING Tier 2!):** Tier 1 fixes + Track E seam tests / removal-proof proposals only.
3. Verify every tier build & guardrail deterministically in 1 command via `node .opencode/skills/foss-remediator/scripts/lite-gate.mjs verify-all --repo . --tier <1|2|3> --base foss-baseline/<ts> --cmd "<native build cmd>" --files <testCsv> --triage-json .foss-remediator/triage.json --cves <n> --forbidden-mock <targetLib> --log <logPath>` (`STOP-003`, `GR-003`, sanitized env `GR-004`, `< 2s` Nexus 403/401 early-abort, local-memory adaptive timeout, `GR-005` tracked + untracked blast check, `GR-002` seal, parent & external-only guards).
4. On build failure, consult `@foss-remediation-architect` for a typed dynamic OODA pivot (max 3 bounded attempts; roll back cleanly to checkpoint on failure).
