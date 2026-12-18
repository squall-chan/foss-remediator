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
1. **Load Full Repo-Specific Synthesis Context (NEVER Static Templates — Principle #10 / `GR-010v2`):**
   - Call `foss_test_gen` (`action: "synthesis-context"`) for the active CVE.
   - Inspect the returned `callSiteCodeSlices` (exact original repo snippets showing invoked methods, arguments/option keys, AND downstream **return-value usage**), `cveReport` context (CVSS, CWE, KEV/EPSS, Sonatype IQ policy, reachability path), `majorUpgradeFailureModes`, `existingTestExemplar`, `structuredCommentContract`, and `testingPrinciplesBrief` (`P1`–`P12`).
   - **Strictly Forbidden:** NEVER call `action: "scaffold"` (`--write-scaffold`) or paste static boilerplate templates — static templates are deterministically blocked (`STATIC_TEMPLATE_FORBIDDEN`).
2. **Synthesize Repo-Specific Tests via LLM With Structured Developer Rationale Comments:**
   - Author native tests matching `existingTestExemplar` grounded in THIS repo's exact methods, parameters, return-value contracts, and 1:1 coverage of every matched `majorUpgradeFailureModes` entry.
   - **Mandatory Structured Comments on Every Test File & Case:** Include a docblock/header comment with all 6 tags:
     - `CVE:` exact CVE ID + library version jump (`installed -> target`)
     - `Call-Site:` `file:line -> EnclosingClass.method -> LibraryClass.method(args)`
     - `Return-Contract:` how THIS repo consumes the return value (fields, casts, null guards, response checks)
     - `Failure-Mode:` specific breaking change, silent default shift, or exploit guarded
     - `Principles:` SOTA principles applied (`P1`–`P12`)
     - `Rationale:` plain-English explanation for developers of what breaks in production if this test fails
3. **Track D & Track E Extra Requirements:**
   - **Track D:** Read `.foss-remediator/evidence/<cve-id>/COVERAGE_IMPACT_AND_TEST_PROPOSAL.md` and cover every matched `CRITICAL`/`HIGH` major-upgrade failure mode 1:1.
   - **Track E:** Lock outbound protocol/wire behavior with an offline loopback stub test (200 OK path/body + non-200 error contract) AND include a post-removal classpath/module absence test (`FOSS_VERIFY_REMOVED=true` / `-Dfoss.verify.removed=true`).
4. **Capture Deterministic Golden Master:**
   - Exercise reaching endpoints with representative inputs; write response captures to `.foss-remediator/golden-master/baseline.json` via `foss_golden_master` (`action: "capture"`), scrubbing dynamic timestamps, UUIDs, and generated IDs.
5. **Author Safe Offline Exploit PoC Regression Test:**
   - Must run 100% offline (e.g., harmless deserialization gadget probe or loopback `127.0.0.1` canary HTTP server — never external URLs or destructive payloads).
   - Guard post-fix assertion behind a flag (`FOSS_VERIFY_EXPLOITS=true` / `-Dfoss.verify.exploits=true` or `FOSS_VERIFY_REMOVED=true`) so baseline runs pass on the vulnerable app while Phase 4 proves mitigation/removal.
6. **Atomic Verify, Audit, Mutate & Seal (`BASELINE_LOCKED`):**
   - Call `foss_test_gen` (`action: "verify-and-seal"` with `requireStructuredComments: true`) to run the native baseline suite (exit code `0`), pass `GR-010v2` (zero static templates, zero target-library mocking, strict call-site traceability, 6-tag structured comments), verify call-site-scoped `confidenceScore >= 80%`, pass `P12` call-site mutation kill check (`mutantsKilled >= 1`), and SHA-256 seal all baseline tests (`BASELINE_LOCKED`).
   - Once sealed, `GR-002` permanently locks those files against modification during remediation, and `foss_audit` (`action: "ci-gate"`) enforces before-vs-after behavioral parity at CI time.
