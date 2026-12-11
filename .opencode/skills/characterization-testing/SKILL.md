---
name: characterization-testing
description: Author black-box Golden Master characterization tests, supplemented Track D major-upgrade test suites, and offline exploit PoC regression tests for low-coverage naive-MVC applications.
---

# Black-Box Characterization & Supplemented Test Authoring

## Rule: Lock Behavior From Outside — Never Refactor To Test
Legacy naive-MVC apps have fat controllers and coupled FOSS calls. Do NOT refactor production classes to inject mocks. Instead, test at external boundaries (HTTP endpoints, CLI I/O, in-memory DB state).

## Procedure
1. **Query the Compact Slice:** Call `foss-repo-map` (`action: "slice"` + `action: "coverage-map"`) for the active CVE to see reaching endpoints and uncovered call sites.
2. **Track D Extra Requirement:** Read `.foss-remediator/evidence/<cve-id>/COVERAGE_IMPACT_AND_TEST_PROPOSAL.md` and implement EVERY supplemented test case listed (happy paths, edge cases, invalid-input error contracts, serialization invariants, framework bootstrap check).
3. **Capture Deterministic Golden Master:**
   - Exercise reaching endpoints with representative inputs; write response captures to `.foss-remediator/golden-master/baseline.json` via `foss-golden-master` (`action: "capture"`), scrubbing dynamic timestamps, UUIDs, and generated IDs.
4. **Author Safe Offline Exploit PoC Regression Test:**
   - Must run 100% offline (e.g., harmless deserialization gadget probe or loopback `127.0.0.1` canary HTTP server — never external URLs or destructive payloads).
   - Guard post-fix assertion behind a flag (e.g., `-Dfoss.verify.exploits=true`) so baseline runs pass on the vulnerable app while Phase 4 proves the exploit is blocked post-remediation.
5. **Seal the Baseline:**
   - Run the baseline test suite and verify exit code 0.
   - Call `foss-state` (`action: "seal-baseline"`) with the exact test and snapshot paths, then transition to `BASELINE_LOCKED`.
   - Once sealed, `GR-002` permanently locks those files against modification during remediation.
