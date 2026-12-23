# HKMA Governance, Blast Radius Scoring & Deterministic Guardrails

## Regulatory Alignment
- **HKMA SPM TM-G-1 (General Principles for Technology Risk Management):** Change-controlled minimal-impact patches, pre/post deterministic verification, rollback checkpoints, and CAB sign-off.
- **HKMA SPM TM-C-1 / C-RAF (Cyber Resilience Assessment Framework):** SBOM inventory, call-graph reachability proof, OpenVEX v0.2.0 attestations, EOL risk elimination, and tamper-evident audit trails.

## Structural Blast Radius vs. Diff Blast Radius
- **Structural Blast Score:** `(4 × DirectCallers) + (1 × TransitiveCallers) + (2 × ReachingEndpoints) + (2 × FrameworkCoConsumers) + SinkBase`
  - `LOW` (`<= 4`), `MEDIUM` (`<= 12`), `HIGH` (`<= 24`), `CRITICAL` (`> 24`).
- **Change-Set Diff Blast Budget (`GR-005`):** `<= 5` non-test files modified, `<= 150` net non-test lines changed, `0` sealed baseline test violations.

## Guardrails (`GR-001`..`GR-010v2`, `STOP-003`)
*(Enforced out-of-band when the guardrail plugin & `cli.mjs ci-gate` are installed; strictly self-enforced by the agent — plus `opencode.json` shell denies where configured — in Standalone Mode.)*
- `GR-001`: Block manifest/source edits before `BASELINE_LOCKED` (baseline tests passing + sealed).
- `GR-002`: Block editing/deleting sealed baseline test files (verify via `sha256sum` in Standalone Mode).
- `GR-003`: Block test-skip flags (`-DskipTests`, `--no-verify`, etc.) and destructive git commands (`git push --force`).
- `GR-004`: Block reading/leaking secrets, keystores (`*.p12`, `*.jks`, `.env`), or credentials.
- `GR-005`: Track and enforce minimal-impact diff blast-radius budget (`<= 5` non-test files, `<= 150` net lines per CVE).
- `GR-006`: Record audit trail of actions & guardrail checks (`.foss-remediator/audit-log.jsonl` when plugin is active, or explicit evidence log in Standalone Mode).
- `GR-007`: Block Track D major-upgrade edits until call-site impact analysis (`impactAssessed`) is documented.
- `GR-008`: Block Track E no-fix code edits until explicit human approval (`humanApprovedPlan: true`) is granted.
- `GR-009`: Block manifest edits targeting versions with `< 3` months remaining OSS EOL.
- `GR-010v2`: Block static/boilerplate test templates (`STATIC_TEMPLATE_FORBIDDEN`) and require LLM-synthesized, call-site-traceable tests carrying 6-tag structured developer rationale comments (`CVE`, `Call-Site`, `Return-Contract`, `Failure-Mode`, `Principles`, `Rationale`), call-site-scoped confidence `>= 80%`, `P12` call-site mutant kill, and clean 9-check (`CI-GATE-01`..`CI-GATE-09`) behavioral parity & blast-radius compliance.
- `STOP-003`: Block marking any static-only, zero-test (`testsExecuted === 0`), or failed-build remediation as `prReady`; every application requires real native build + test execution evidence (`buildStatus`, `buildVerified`, saved build logs).
