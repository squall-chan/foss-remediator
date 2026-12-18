---
name: foss-gen-tests
description: "Synthesize 100% repo-specific LLM tests (NEVER static templates) grounded in call-site snippets, return-value usage, CVE context, major-upgrade failure modes, structured developer comments, and behavioral-parity verification."
---

Use MCP tool `foss_test_gen` (`action: "synthesis-context"`) for the specified CVE — **NEVER use static templates or `action: "scaffold"` (`STATIC_TEMPLATE_FORBIDDEN`)**. Synthesize 100% repo-specific native tests grounded in the returned call-site code snippets (methods, arguments/options, downstream return-value usage), CVE report context, major-upgrade failure modes, and the 12 SOTA testing design principles (`P1`–`P12`), documenting every test with structured developer rationale comments (`CVE:`, `Call-Site:`, `Return-Contract:`, `Failure-Mode:`, `Principles:`, `Rationale:`). Run `foss_test_gen` (`action: "verify-and-seal"` with `requireStructuredComments: true`) until call-site-scoped `confidenceScore >= 80%`, `P12` call-site mutation kills `>= 1`, and all baseline tests pass before sealing.
