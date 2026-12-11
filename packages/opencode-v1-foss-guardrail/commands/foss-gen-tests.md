---
description: Generate structured test-case matrices, runnable test scaffolds, and confidence scores for Track D major upgrades or Track E EOL/no-fix library removal.
agent: foss-test-architect
---

Assist with high-confidence test generation for `$ARGUMENTS`:
1. Call `foss_test_gen` with `action: "plan"` to generate the 6-dimension `TEST_GENERATION_PLAN.md` and `test-plan.json` (covering boundary happy paths, edge/error contracts, breaking-API deltas for Track D OR outbound wire-contract seam stubs for Track E library removal, plus exploit/classpath-absence proofs).
2. Call `foss_test_gen` with `action: "scaffold"` (`writeToTestDir: true`) to emit runnable ecosystem-native test scaffolds (respecting `GR-002` so sealed baseline tests are never overwritten).
3. Refine any placeholder payloads using compact `foss_repo_map` slices (`maxTokens <= 1500`), run the test suite against the current baseline to prove 100% pass, and call `foss_test_gen` (`action: "confidence"`) to verify `confidenceScore >= 80%` before sealing via `foss_state` (`seal-baseline`).
