---
name: foss-preflight
description: "Run Phase 0 environment preparation pre-flight check for restricted environments (runtime, cache, proxy/mirror readiness) and emit ENV_PREPARATION_GUIDE.md."
---

Use MCP tool `foss_audit` (`action: "preflight"`, `targetDir: "."`) to verify application runtime availability, local dependency cache readiness, and corporate proxy/mirror configuration. Guide the user through any missing Environment Preparation steps in `.foss-remediator/ENV_PREPARATION_GUIDE.md` before starting Phase 1 remediation.
