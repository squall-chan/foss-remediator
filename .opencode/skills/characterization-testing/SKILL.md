---
name: characterization-testing
description: Author black-box Golden Master characterization tests, supplemented Track D major-upgrade test suites, and offline exploit PoC regression tests for low-coverage naive-MVC applications.
---

# Black-Box Characterization & Supplemented Test Authoring

## Rule: Isolate External Dependencies with Mock Objects — Never Refactor Naive MVC
Legacy naive-MVC apps have fat controllers and coupled FOSS calls. Do NOT refactor production classes into Hexagonal/DDD just to test. Instead:
- **Use Mock Objects for External / Heavy Dependencies:** Replace real databases, network APIs, file systems, and message brokers with simulated stand-in **mock objects** via framework-native test hooks (e.g., Spring `@MockBean` / Mockito `@Mock` + `verify(...)`, Vitest/Jest `vi.fn()`/`vi.mock()`, Python `unittest.mock.MagicMock`/`@patch` + `assert_called_once_with`, Go `gomock`, .NET `Moq`) so tests return predictable data, run 100% offline, and verify *how* your code called its dependencies.
- **Keep the Target FOSS Library Real:** Never mock away the vulnerable library itself that is being upgraded or replaced—run the real target library inside the isolated test boundary so breaking API changes and exploit regressions are caught deterministically.

## Procedure
1. **Query the Compact Slice & Generate Confidence Test Matrix:**
   - Call `foss_repo_map` (`action: "slice"` + `action: "coverage-map"`) for the active CVE.
   - For **Track D (Major Version Upgrade)** and **Track E (Removing/Replacing No-Fix/EOL Libraries)**, call **`foss_test_gen`**:
     - `action: "plan"` → creates 6-dimension `TEST_GENERATION_PLAN.md` (`BOUNDARY_HAPPY_PATH`, `EDGE_AND_ERROR_CONTRACT`, `BREAKING_API_DELTA` or `WIRE_CONTRACT_SEAM`, `EXPLOIT_OR_REMOVAL_PROOF`, `FRAMEWORK_BOOTSTRAP`).
     - `action: "scaffold"` (`writeToTestDir: true`) → emits runnable ecosystem-native test scaffolds (e.g., Spring `MockMvc` + offline loopback `HttpServer` wire-contract stubs + post-removal `ClassNotFoundException` absence checks).
     - `action: "confidence"` → verify `confidenceScore >= 80%` before sealing the baseline!
2. **Track D Extra Requirement:** Read `.foss-remediator/evidence/<cve-id>/COVERAGE_IMPACT_AND_TEST_PROPOSAL.md` and ensure every supplemented test case is covered.
3. **Track E Library-Removal Extra Requirement:** Before removing or replacing an unpatched/EOL library (e.g., `commons-httpclient:3.1`), lock outbound protocol/wire behavior with an offline loopback stub test (200 OK path/body + non-200 error contract) AND include a post-removal classpath/module absence test (`-Dfoss.verify.removed=true`).
4. **Capture Deterministic Golden Master:**
   - Exercise reaching endpoints with representative inputs; write response captures to `.foss-remediator/golden-master/baseline.json` via `foss_golden_master` (`action: "capture"`), scrubbing dynamic timestamps, UUIDs, and generated IDs.
5. **Author Safe Offline Exploit PoC Regression Test:**
   - Must run 100% offline (e.g., harmless deserialization gadget probe or loopback `127.0.0.1` canary HTTP server — never external URLs or destructive payloads).
   - Guard post-fix assertion behind a flag (e.g., `-Dfoss.verify.exploits=true` or `-Dfoss.verify.removed=true`) so baseline runs pass on the vulnerable app while Phase 4 proves mitigation/removal.
6. **Seal the Baseline:**
   - Run the baseline test suite and verify exit code 0.
   - Call `foss_state` (`action: "seal-baseline"`) with the exact test and snapshot paths, then transition to `BASELINE_LOCKED`.
   - Once sealed, `GR-002` permanently locks those files against modification during remediation.
