---
name: foss-gen-tests
description: "Generate a 6-dimension confidence test plan, runnable native test scaffold, and readiness score for a Track D major upgrade or Track E EOL library removal."
---

Use MCP tool `foss_test_gen` (`action: "plan"`, then `"scaffold"` with `writeToTestDir: true`, then `"confidence"`) for the specified CVE. Refine the scaffold with real boundary, error-contract, wire-seam/breaking-API, and gated exploit/removal assertions until `confidenceScore >= 80%` and all baseline tests pass before sealing.
