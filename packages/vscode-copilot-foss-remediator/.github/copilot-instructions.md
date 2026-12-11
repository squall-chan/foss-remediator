# FOSS Vulnerability Remediator — VS Code GitHub Copilot Instructions

When remediating FOSS/CVE vulnerabilities in this repository, follow these banking minimal-impact rules:

1. **Zero Big-Bang Refactoring:** Keep changes strictly minimal (`<= 5` non-test files, `<= 150` net changed lines). Never refactor naive MVC into Hexagonal/DDD inside a vulnerability remediation change set.
2. **Use `foss_*` MCP Tools First:** Always index the repository via `foss_repo_map` (`build` / `slice`, `<= 1,500` tokens) and triage via `foss_sca` before reading source files or editing manifests.
3. **SemVer Minor-First & Minimum 3+ Month OSS EOL Horizon (`GR-009`):** Always prefer the latest EOL-safe (`>= 90` days remaining OSS support) minor/patch version on the same major line first. Reject imminent-EOL branches.
4. **Test-First Confidence Before Editing (`GR-001`, `GR-002`, `GR-007`):**
   - Track A (unreachable symbol) → emit OpenVEX v0.2.0 via `foss_vex` (**0 code edits**).
   - Track D (major upgrade) → run `foss_impact` + `foss_test_gen` (`plan` / `scaffold` / `confidence >= 80%`), verify baseline tests pass, and seal them (`foss_state seal-baseline`) before modifying any manifest.
   - Track E (no upstream fix / EOL) → run `foss_impact` + `foss_test_gen` and **pause at `PROPOSAL_READY` (`GR-008`)** until Architect/AppSec explicitly records `humanApprovedPlan: true`.
5. **Never Skip Tests or Touch Secrets (`GR-003`, `GR-004`):** Never pass `-DskipTests`, `--no-verify`, or read `.env` / `*.p12` / `*.jks` / `application-prod*`.
6. **Always Emit Evidence & Human Review Report:** Finish every run with `foss_audit` (`bundle-evidence` + `human-review-report`) so `.foss-remediator/evidence/HUMAN_REVIEW_REPORT.md` is ready for human sign-off. Never auto-push or auto-merge.
