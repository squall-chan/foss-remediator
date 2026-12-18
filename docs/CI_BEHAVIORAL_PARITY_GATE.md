# CI Behavioral-Parity & Test Confidence Gate (`foss-remediator ci-gate`)

To guarantee that **application behavior before and after a FOSS dependency upgrade is identical** — and automatically **block PR merges in CI** whenever behavioral drift, missing exploit proof, or weak/tautological tests are detected — run `ci-gate` as a required CI status check.

## What `ci-gate` Enforces (8 Deterministic Blocking Checks)

| Gate | Standard / Rule | Blocks PR Merge When... |
| :---: | :--- | :--- |
| **`CI-GATE-01`** | `GR-002` / Principle `P6` | Any SHA-256 sealed baseline characterization test was modified or deleted, or a Track D/E upgrade has `0` sealed baseline tests. |
| **`CI-GATE-02`** | `STOP-003` | Native post-upgrade build/test suite failed (`exitCode != 0`) or was never executed (static-only verification is always blocked). |
| **`CI-GATE-03`** | `P10` (`FOSS_VERIFY_EXPLOITS=true`) | Dual-mode offline CVE exploit / dead-removal proof test failed or was never executed for high-risk CVEs. |
| **`CI-GATE-04`** | `GR-010v2` (`P2` / `P3`) | Any test uses a **static template / boilerplate scaffold (`STATIC_TEMPLATE_FORBIDDEN`)**, contains tautologies (`assertTrue(true)`), unimplemented stubs, mocks the target FOSS library itself, fails strict call-site method traceability against `code-graph.sqlite`, or lacks required structured developer rationale comments (`MISSING_STRUCTURED_DEVELOPER_COMMENTS` when `--require-structured-comments` is enabled). |
| **`CI-GATE-05`** | `P1`–`P9` (Call-Site-Scoped Confidence) | Call-site-scoped confidence `< 80%` (ignoring unrelated tests in other modules) or any matched `CRITICAL` major-upgrade failure mode (`major-upgrade-failure-modes.mjs`) has `0` test coverage. |
| **`CI-GATE-06`** | `P12` / `ONT-C08` (Fail-Closed Mutation) | Synthetic call-site mutants killed `=== 0` on high-risk tracks, OR all mutants were stillborn without `100%` native line-coverage fallback. |
| **`CI-GATE-07`** | `P6` / `P7` (Golden Master Parity) | Before-vs-after Golden Master snapshots show ANY numeric/financial precision drift, schema removal, or unintended HTTP status regression, OR unapproved behavioral diffs. |
| **`CI-GATE-08`** | Native Coverage (JaCoCo / LCOV / Coverage.py) | A native coverage report exists in the repo and proves `0%` execution on the vulnerable library's call-site lines. |

## Mandatory Zero-Static-Template Rule & Structured Developer Rationale Comments (`Principle #10` / `P3`)

Test case generation can **NEVER** use static templates or canned boilerplate scaffolds (`cli.mjs gen-tests --write-scaffold` and `foss_test_gen(action: "scaffold")` are deterministically blocked). Every test MUST be **synthesized by an LLM** backed by repo-specific code snippets (invoked methods, arguments/options, downstream return-value usage), CVE report context, major-upgrade failure modes, and the 12 SOTA testing design principles (`P1`–`P12`).

To make every generated test immediately understandable and reviewable by developers, every synthesized test file and test case MUST include structured context-rich rationale comments with all 6 tags:

| Tag | What Developers Immediately See |
| :--- | :--- |
| **`CVE:`** | Exact CVE ID and library version transition (`installed -> target`) |
| **`Call-Site:`** | Exact `file:line -> EnclosingClass.method -> LibraryClass.method(args)` in THIS repo |
| **`Return-Contract:`** | How THIS repo consumes the return value (accessed fields, casts, null guards, HTTP/response checks) |
| **`Failure-Mode:`** | Specific major-upgrade breaking API, silent default change, precision shift, or CVE exploit guarded |
| **`Principles:`** | Exact SOTA testing principles (`P1`–`P12`) implemented by this test |
| **`Rationale:`** | Plain-English explanation of what breaks in production if this test fails |

```java
/**
 * CVE: CVE-2022-1471 (org.yaml:snakeyaml 1.33 -> 2.2)
 * Call-Site: src/main/java/.../FxRateConfigService.java:42 -> parseRateYaml() -> Yaml.load(yamlText)
 * Return-Contract: Casts Map<String, Object>, reads "currency", "rate", "cutoff"; throws IllegalArgumentException on null/empty
 * Failure-Mode: SnakeYAML 2.x removes no-arg new Constructor() and requires LoaderOptions; rejects arbitrary Java gadget tags
 * Principles: P1, P2, P3, P4, P5, P6, P10, P12
 * Rationale: Pins the exact YAML keys and BigDecimal rate conversion our FX service relies on while proving gadget tags fail closed.
 */
```

## Grounded Developer Evidence Outputs

Every CI run writes both machine-readable JSON and a junior-friendly Markdown report directly into `.foss-remediator/evidence/`:

- **`.foss-remediator/evidence/CI_BEHAVIORAL_PARITY_GATE.json`** — Full structured evidence (per-call-site coverage, failure-mode guard matrix, extracted structured developer rationales, exact mutated lines & kill status, Golden Master diff table, native line/branch hits).
- **`.foss-remediator/evidence/CI_BEHAVIORAL_PARITY_GATE.md`** — Developer-readable PR summary showing exactly *why* CI passed or *which line/method/failure-mode* blocked merge, the extracted **Structured Developer Rationale Comments** table, and how to fix any blocker.
- Both `.foss-remediator/evidence/HUMAN_REVIEW_REPORT.md` and per-CVE `DEEP_DIVE.md` / `SUMMARY.md` automatically embed these tables.

## Drop-In GitHub Actions Check

```yaml
name: FOSS Behavioral Parity Gate
on: [pull_request]
jobs:
  behavioral-parity-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Run native build + coverage + sealed tests
        run: ./mvnw test jacoco:report # or npm test -- --coverage / pytest --cov --cov-report=json
      - name: Enforce FOSS Behavioral-Parity CI Gate (exits 2 on regression)
        run: |
          node /opt/cyber-core-harness/cli.mjs ci-gate \
            --target . \
            --min-confidence 80 \
            --run-build \
            --run-mutation \
            --require-golden-master \
            --require-structured-comments
      - name: Upload grounded developer evidence on pass or block
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: foss-behavioral-parity-evidence
          path: .foss-remediator/evidence/
```
