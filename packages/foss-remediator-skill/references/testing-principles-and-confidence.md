# Engineering & Testing Principles Behind Confidence Test Generation

To guarantee confidence when upgrading major versions (Track D) or removing/replacing EOL libraries (Track E) in naive-MVC applications with low test coverage, generated test suites follow **7 industry-recognized principles**:

1. **Characterization & Golden Master Testing** (*Michael Feathers, Working Effectively with Legacy Code*)
   - Lock *actual observed behavior* of affected endpoints and services before modifying any library.
2. **Mock Object Isolation & Interaction Verification** (*Mock Objects Pattern — Agile Alliance / OOPSLA*)
   - A **mock object** is a simulated stand-in for a real dependency (database, network API, file system, or message broker) used to isolate the code under test, return predictable data, and verify *how* your code called it (method, arguments, invocation count, error handling).
   - **Isolation Rule:** Mock surrounding external dependencies using framework-native hooks without refactoring MVC (Java: Mockito `@Mock`/`@MockBean` + `verify(...)`; JS/TS: Vitest/Jest `vi.fn()`/`vi.mock()`; Python: `unittest.mock.MagicMock`/`@patch` + `assert_called_once_with`; Go: `gomock`; .NET: `Moq`; Ruby: RSpec `double`; PHP: PHPUnit `createMock()`), while keeping the **target FOSS library under upgrade/replacement real** so breaking API and runtime regressions are always caught.
3. **Boundary & Wire-Contract Seams** (*Feathers' Object/Protocol Seams + Consumer-Driven Contract Testing / Pact*)
   - Assert at stable HTTP/wire seams (`MockMvc` / local loopback `HttpServer`) alongside mock objects so the exact same suite validates both the old library and its replacement without refactoring MVC.
4. **Risk-Based Testing (RBT) Targeted by Call-Graph Centrality** (*ISTQB + NIST SSDF RV.1/RV.2*)
   - Concentrate assertions on reachable sinks, 1st-degree callers, and reaching HTTP endpoints rather than chasing 100% blanket line coverage.
5. **Equivalence Partitioning & Boundary Value Analysis (EP/BVA)** (*ISTQB*)
   - Exercise nominal happy path, blank/null/malformed boundaries, and upstream 5xx/error partitions cleanly (using mock failure injection to simulate downstream exceptions deterministically).
6. **Negative Security & Clean-Classpath Verification** (*OWASP ASVS + NIST SSDF PW.4*)
   - Offline exploit PoC (`-Dfoss.verify.exploits=true`) for Track D, or `ClassNotFoundException` / `MODULE_NOT_FOUND` (`-Dfoss.verify.removed=true`) for Track E.
7. **Anti-Tautology & Test-Integrity Locking (`GR-002`)**
   - Seal passing baseline tests before touching production code so the agent cannot weaken assertions to fake a green build.

## 6 Confidence Dimensions (`threshold >= 80%`)
- `BOUNDARY_HAPPY_PATH`
- `EDGE_AND_ERROR_CONTRACT`
- `BREAKING_API_DELTA` (Track D) / `WIRE_CONTRACT_SEAM` (Track E)
- `EXPLOIT_OR_REMOVAL_PROOF`
- `FRAMEWORK_BOOTSTRAP`

## Honest Residual Blind Spots (Verify in UAT/Staging)
- Live TLS/mTLS PKI trust stores and SNI validation
- Real downstream latency, connect/read timeouts, and connection-pool sizing under load
- Dynamic class loading / reflection driven by external runtime configs
