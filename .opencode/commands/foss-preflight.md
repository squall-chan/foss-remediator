---
description: Run Phase 0 restricted-environment pre-flight check (runtime, build tool, dependency cache, corporate proxy/mirror readiness) and emit .foss-remediator/ENV_PREPARATION_GUIDE.md.
---

Call `foss_audit` with `action: "preflight"` and `targetDir: "."` (or the specified target directory). Present the Pre-Flight Readiness Matrix and exact Environment Preparation commands to the user if any runtime or local cache needs setup before Phase 1.
