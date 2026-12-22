---
description: Run Phase 3 checkpointed minimal-impact remediation (<=5 non-test files, <=150 net lines) with retired-method adaptations and dynamic OODA build pivots.
agent: foss-remediator
---

Apply minimal-impact remediation for `$ARGUMENTS` following `.opencode/skills/foss-remediator/references/standalone-manual-workflow.md`:
1. Confirm `.foss-remediator/baseline-seal.sha256` exists and baseline tests passed (`GR-001`), and create a Git rollback checkpoint before editing.
2. Apply the smallest valid patch matching the assigned tier & track (`GR-005`: `<= 5` non-test files, `<= 150` net lines per CVE; zero big-bang MVC refactoring; never edit Track E production code without explicit human sign-off `GR-008`):
   - **Tier 1:** Parent/BOM same-major bump, Track B dead removal, Track C minor/patch upgrade (`>= 3m` EOL).
   - **Tier 2 (`T1 + D`):** Track D major upgrade + surgical retired-method / breaking-API call-site adaptation.
3. Run the real native build + full test suite with generous timeouts (`15–30m+`, zero skip flags — `GR-003`, `STOP-003`), saving logs to `tier-{1,2,3}-build.log`.
4. If build fails, consult `@foss-remediation-architect` for a dynamic OODA pivot (up to 3 bounded attempts; roll back cleanly on failure).
