---
description: Run Phase 2 black-box Golden Master characterization testing and seal baseline hashes for a CVE.
agent: foss-test-architect
---

Lock behavioral parity for `$ARGUMENTS`:
1. Query `foss-repo-map` (`slice` + `coverage-map`) for the target CVE.
2. If Track D, implement all supplemented test cases from `COVERAGE_IMPACT_AND_TEST_PROPOSAL.md`.
3. Write black-box boundary characterization tests + an offline exploit PoC regression test.
4. Run baseline tests, capture Golden Master baseline via `foss-golden-master`, and seal files via `foss-state` (`seal-baseline` -> `BASELINE_LOCKED`).
