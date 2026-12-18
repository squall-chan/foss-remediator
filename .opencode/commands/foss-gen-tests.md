---
description: Synthesize 100% repo-specific LLM tests (NEVER static templates) grounded in call-site snippets, return-value usage, CVE context, major-upgrade failure modes, structured developer comments, and CI behavioral-parity verification.
agent: foss-test-architect
---

Synthesize high-confidence, behavioral-parity tests for `$ARGUMENTS` (NEVER use static templates or `action: "scaffold"`):
1. Call `foss_test_gen` with `action: "synthesis-context"` to load exact original repo snippets (`callSiteCodeSlices` showing invoked methods, parameters/options, and downstream **return-value usage**), `cveReport` context, `majorUpgradeFailureModes`, `existingTestExemplar`, `structuredCommentContract`, and the **12 Industry SOTA Testing Design Principles (`P1`–`P12`)**.
2. Author 100% repo-specific native tests directly into the repository's test directory (respecting `GR-001` & `GR-002`), covering every actual call site, return-value contract, `CRITICAL`/`HIGH` major-upgrade failure mode, and gated offline exploit/removal proof — keeping the target FOSS library REAL while mocking only external DI collaborators.
3. Supplement every test file and test case with **structured developer rationale comments** containing all 6 tags (`CVE:`, `Call-Site:`, `Return-Contract:`, `Failure-Mode:`, `Principles:`, `Rationale:`) so developers can immediately relate each test to their own code and understand *why* it protects the upgrade.
4. Run `foss_test_gen` (`action: "verify-and-seal"` with `requireStructuredComments: true`) to prove baseline tests pass (exit `0`), pass `GR-010v2` + call-site-scoped `confidenceScore >= 80%` + `P12` call-site mutation kill check, and SHA-256 seal the baseline (`BASELINE_LOCKED`).
