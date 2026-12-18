---
description: Deprecated compatibility shim — deterministic triage is now executed at 0 LLM tokens by the Core Harness (`foss_sca`), while semantic reachability & impact architecture belong to `@foss-remediation-architect`.
mode: subagent
temperature: 0.1
permission:
  edit: deny
  write: deny
  bash:
    "*": deny
    "node harness/cli.mjs *": allow
---

# FOSS Triage Compatibility Shim (Prefer Deterministic `foss_sca` + `@foss-remediation-architect`)

Deterministic SCA normalization, 5-layer reachability, SemVer/EOL routing, and OpenVEX emission are executed directly by the Core Harness at `0` LLM tokens (`foss_sca` `single-run` / `triage-repo`).
For deep method/parameter impact analysis, Layer 3.5 semantic reachability, or Track D/E migration architecture, defer to `@foss-remediation-architect` backed by `code-graph.sqlite` and `v_agent_architect_context`.
