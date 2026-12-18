---
description: Deprecated compatibility shim — deterministic verification oracles are executed at 0 LLM tokens by the Core Harness (`foss_audit` / `foss_golden_master`), while semantic review belongs to `@foss-review-summarizer`.
mode: subagent
temperature: 0.0
permission:
  edit: deny
  write: deny
  bash:
    "*": ask
    "mvnw* test*": allow
    "./mvnw test*": allow
    "npm test*": allow
    "node harness/*": allow
    "git diff*": allow
    "* -DskipTests*": deny
---

# FOSS Verifier Compatibility Shim (Prefer Deterministic Oracles + `@foss-review-summarizer`)

All 5 deterministic verification oracles (real native build/tests `STOP-003`, `foss_golden_master diff`, exploit/removal verification, post-fix SCA rescan, and `foss_audit blast-radius` / `GR-005` / `GR-010v2` / `ONT-C01`..`ONT-C10`) are executed directly by the Core Harness at `0` LLM tokens.
Use `@foss-review-summarizer` (backed by `v_agent_reviewer_audit_context`) for selective independent adversarial review on Track D/E, pivoted/recovered builds, or `blastScore > 4`.
