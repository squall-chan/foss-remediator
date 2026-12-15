# FOSS Vulnerability Remediator — VS Code GitHub Copilot Instructions

When remediating FOSS/CVE vulnerabilities in this repository, follow these banking minimal-impact rules:

1. **Zero Big-Bang Refactoring:** Keep changes strictly minimal (`<= 5` non-test files, `<= 150` net changed lines). Never refactor naive MVC into Hexagonal/DDD inside a vulnerability remediation change set.
2. **Parallel External Intel → Multi-Nexus Triage → Source-Map First:** Query reliable external CVE fix sources (**OSV.dev**, **NVD**, **CISA KEV**, **FIRST EPSS**, plus **Sonatype IQ** with dynamic internal URLs and 10s failover) in parallel, triage against all available internal/multiple Nexus registries (`NEXUS_URLS`), and always index via `foss_repo_map` (`build` / `slice`, `<= 1,500` tokens) before reading source files or editing manifests.
3. **SemVer Minor-First, Parent-BOM-First & Minimum 3+ Month OSS EOL Horizon (`GR-009`):** Always prefer the latest EOL-safe (`>= 90` days remaining OSS support) minor/patch version on the same major line first; evaluate Maven `<parent>` / imported BOMs before child CVEs; run portfolio apps in full parallel when no Parent BOM dependencies exist and in Adaptive DAG Waves when they do.
4. **Test-First Confidence, Mock Object Isolation & Sealing (`GR-001`, `GR-002`, `GR-007`):**
   - Isolate external dependencies (databases, network APIs, file systems) using **mock objects** (`@Mock`/`@MockBean` + `verify`, `vi.fn()`/`vi.mock()`, `unittest.mock.MagicMock`/`@patch`) returning predictable data and verifying call interactions—while keeping the upgraded/replaced FOSS library itself real.
   - Track A (unreachable symbol) → emit OpenVEX v0.2.0 via `foss_vex` (**0 code edits**).
   - Track D (major upgrade) → run `foss_impact` + `foss_test_gen` (`plan` / `scaffold` / `confidence >= 80%`), verify baseline tests pass, and seal them (`foss_state seal-baseline`) before modifying any manifest.
   - Track E (no upstream fix / EOL) → run `foss_impact` + `foss_test_gen` and **pause at `PROPOSAL_READY` (`GR-008`)** until Architect/AppSec explicitly records `humanApprovedPlan: true`.
5. **Never Skip Tests or Touch Secrets (`GR-003`, `GR-004`):** Never pass `-DskipTests`, `--no-verify`, or read `.env` / `*.p12` / `*.jks` / `application-prod*`.
6. **Always Emit Evidence & Human Review Report:** Finish every run with `foss_audit` (`bundle-evidence` + `human-review-report`) so `.foss-remediator/evidence/HUMAN_REVIEW_REPORT.md` is ready for human sign-off. Never auto-push or auto-merge.
