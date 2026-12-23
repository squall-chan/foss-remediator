# Engineering & Testing Principles Behind Context-Backed LLM Test Synthesis

To guarantee **before-and-after behavioral parity** when upgrading major versions (Track D), applying risky minor upgrades, or removing/replacing EOL libraries (Track E) in naive-MVC applications with low test coverage, test synthesis enforces **Zero Static Templates** and **12 industry SOTA testing design principles (`P1`–`P12`)**:

## Non-Negotiable Principle: NEVER Static Templates — Mandatory Context-Backed LLM Synthesis (`P3` / `GR-010v2`)

Static boilerplate templates and canned scaffolds (`--write-scaffold` / `action: "scaffold"`, or copy-pasted generic test skeletons) are **strictly forbidden** (`STATIC_TEMPLATE_FORBIDDEN`). Every test MUST be synthesized by an LLM fed with:
1. **Exact original repository source snippets with line-numbered surrounding code (`±12` lines + `>>>` call-site marker)** showing the invoked library methods, passed arguments/option keys, and **downstream return-value usage & caller contracts**,
2. **Full CVE report context** (CVSS, CWE, KEV/EPSS, Sonatype IQ policy/report, reachability path),
3. **Library-specific major-upgrade failure modes & retired/changed method diagnostics** (breaking API changes, retired constructors/methods, silent default shifts, return-type/precision drift, exception shifts, security hardening),
4. **Repository Confluence architecture & `Agent.md` invariants**, and
5. **The repository's own existing test exemplar** for idiomatic style and framework wiring, organized cleanly by tier (`pr-package/tests/tier-{1,2,3}-*/`).

### Mandatory 6-Tag Structured Developer Rationale Comments

Every synthesized test file and test case MUST include an idiomatic docblock/header comment with all 6 structured tags so developers can immediately relate each test back to their code and understand *why* it protects the upgrade:

- **`CVE:`** Exact CVE ID and library version transition (`installed -> target`)
- **`Call-Site:`** Exact `file:line -> EnclosingClass.method -> LibraryClass.method(args)` in this repo
- **`Return-Contract:`** How this repo consumes the return value (accessed fields, casts, null guards, HTTP/response checks)
- **`Failure-Mode:`** Specific major-upgrade breaking API, silent default shift, precision change, or CVE exploit guarded
- **`Principles:`** Exact SOTA testing principles (`P1`–`P12`) applied by this test
- **`Rationale:`** Plain-English explanation of what breaks in production if this test fails

## 12 Industry SOTA Testing Design Principles (`P1`–`P12`)

1. **`P1` Behavior-First Sociable Testing** (*Khorikov / Google SWE Book*) — Assert observable domain outputs and caller contracts rather than brittle library internals.
2. **`P2` Mock Object Isolation & Real Target FOSS Library** (*Mock Objects Pattern — Agile Alliance / OOPSLA*)
   - Mock surrounding external dependencies (database, network API, file system, message broker) using framework-native hooks without refactoring naive MVC (Java: Mockito `@Mock`/`@MockBean` + `verify(...)`; JS/TS: Vitest/Jest `vi.fn()`/`vi.mock()`; Python: `unittest.mock.MagicMock`/`@patch` + `assert_called_once_with`; Go: `gomock`; .NET: `Moq`; Ruby: RSpec `double`; PHP: PHPUnit `createMock()`).
   - **Hard Isolation Rule:** Always keep the **target FOSS library under upgrade/replacement 100% real** so breaking API and runtime regressions are caught deterministically (`GR-010v2` blocks any test mocking the target library).
3. **`P3` Zero Static Templates — Mandatory Context-Backed LLM Synthesis & Structured Developer Comments** — Every test anchors to real repo call sites, return-value usage, and major-upgrade failure modes with 6-tag developer rationale comments.
4. **`P4` Equivalence Partitioning & Boundary Value Analysis (`EP/BVA`)** (*ISTQB*) — Exercise nominal, null/blank, malformed, and boundary inputs across every actual call-site parameter/option key.
5. **`P5` Branch & Exception Contract Pinning** — Pin every surrounding `if`/guard branch and caught exception around the library invocation.
6. **`P6` Characterization & Golden Master Locking (`GR-002`)** (*Michael Feathers, Working Effectively with Legacy Code*) — Lock observed baseline behavior and SHA-256 seal passing tests before modifying manifests so assertions cannot be weakened later.
7. **`P7` Differential Behavioral Parity** — Compare before-and-after Golden Master snapshots, hard-blocking numeric/financial precision drift, removed schema keys, or unintended HTTP status regressions.
8. **`P8` Metamorphic & Property Invariants** — Assert round-trip, idempotency, determinism, and schema invariants across library upgrades.
9. **`P9` Boundary & Wire-Contract Seams** (*Feathers' Object/Protocol Seams & Pact*) — Assert at stable HTTP/wire seams (`MockMvc` / offline loopback `HttpServer`) so the exact same suite validates both the old library and its replacement without refactoring MVC.
10. **`P10` Negative Security & Clean-Classpath Dual-Mode Proof** (*OWASP ASVS + NIST SSDF PW.4*) — Offline exploit PoC (`FOSS_VERIFY_EXPLOITS=true`) for Track D, or runtime absence proof (`FOSS_VERIFY_REMOVED=true`) for Track E.
11. **`P11` FIRST / xUnit Test Hygiene** — Fast, isolated, repeatable, self-verifying tests matching the repo's own conventions.
12. **`P12` Fail-Closed Call-Site Mutation Sensitivity** (*Meta TestGen-LLM / ACH*) — Inject targeted call-site mutants in a byte-exact rollback sandbox; generated tests MUST kill `>= 1` mutant (or hold `100%` native line coverage when mutants are stillborn) to prove tests genuinely exercise the vulnerable call site.

## Call-Site-Scoped Confidence Score (`threshold >= 80%`) & 9-Check CI Gate

All 5 CVE-specific dimensions (`BOUNDARY_HAPPY_PATH`, `EDGE_AND_ERROR_CONTRACT`, `BREAKING_API_DELTA` / `WIRE_CONTRACT_SEAM`, `EXPLOIT_OR_REMOVAL_PROOF`) are scored **strictly against tests exercising the target CVE/call-site** (never inflated by unrelated smoke tests), paired with app-wide `FRAMEWORK_BOOTSTRAP`, 1:1 `CRITICAL` major-upgrade failure-mode coverage, and native line/branch coverage reports (JaCoCo, LCOV, Istanbul, Coverage.py, Cobertura).

At merge time, enforce **9 blocking behavioral-parity & blast-radius checks (`CI-GATE-01`..`CI-GATE-09`)** — automated via `cli.mjs ci-gate` (exiting `2` on regression) when the Cyber Core Harness is installed, or manually verified in Standalone Mode per [standalone-manual-workflow.md](standalone-manual-workflow.md): sealed baseline integrity (`sha256sum`), real build/test execution (`testsExecuted >= 1`), dual-mode exploit proof, `GR-010v2` zero-static-template + structured-comment audit, call-site-scoped confidence + failure-mode coverage, fail-closed `P12` mutation sensitivity, Golden Master behavioral parity, native call-site coverage proof, and `GR-005` diff blast-radius budget (`<= 5` non-test files, `<= 150` net lines).

## Honest Residual Blind Spots (Verify in UAT/Staging)
- Live TLS/mTLS PKI trust stores and SNI validation
- Real downstream latency, connect/read timeouts, and connection-pool sizing under load
- Dynamic class loading / reflection driven by external runtime configs
