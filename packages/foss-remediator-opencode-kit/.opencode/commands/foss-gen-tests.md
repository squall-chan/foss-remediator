---
description: Synthesize 100% repo-specific LLM tests (P1-P12, 6-tag developer comments, NEVER static templates), verify P12 mutant kill, and SHA-256 seal the baseline.
agent: foss-test-architect
---

Synthesize and seal behavioral-parity baseline tests for `$ARGUMENTS` following `.opencode/skills/foss-remediator/references/testing-principles-and-confidence.md` and `references/standalone-manual-workflow.md` (NEVER use static templates — `GR-010v2`):
1. Extract `±12`-line call-site snippets (`rg -n -C 12`), downstream return-value usage, CVE context, major-upgrade failure modes / retired methods, and 1 existing repo test exemplar.
2. Author 100% repo-specific native tests under the repo's test directory (zero manifest/production edits — `GR-001`), keeping the target FOSS library REAL while mocking external I/O collaborators (`P2`), with gated offline exploit/removal proofs (`FOSS_VERIFY_EXPLOITS=true` / `FOSS_VERIFY_REMOVED=true`).
3. Include all **6 mandatory structured comment tags** (`CVE:`, `Call-Site:`, `Return-Contract:`, `Failure-Mode:`, `Principles:`, `Rationale:`) on every generated test file and test case.
4. Run the native test suite (exit `0`, zero skip flags — `GR-003`), execute a manual `P12` call-site mutant verification + clean `git checkout -- <file>` revert for Track D/E, and record SHA-256 hashes in `.foss-remediator/baseline-seal.sha256` (`GR-002`).
