# HKMA Governance, Blast Radius Scoring & Deterministic Guardrails

## Regulatory Alignment
- **HKMA SPM TM-G-1 (General Principles for Technology Risk Management):** Change-controlled minimal-impact patches, pre/post deterministic verification, rollback checkpoints, and CAB sign-off.
- **HKMA SPM TM-C-1 / C-RAF (Cyber Resilience Assessment Framework):** SBOM inventory, call-graph reachability proof, OpenVEX v0.2.0 attestations, EOL risk elimination, and tamper-evident audit trails.

## Structural Blast Radius vs. Diff Blast Radius
- **Structural Blast Score:** `(4 × DirectCallers) + (1 × TransitiveCallers) + (2 × ReachingEndpoints) + (2 × FrameworkCoConsumers) + SinkBase`
  - `LOW` (`<= 4`), `MEDIUM` (`<= 12`), `HIGH` (`<= 24`), `CRITICAL` (`> 24`).
- **Change-Set Diff Blast Budget (`GR-005`):** `<= 5` non-test files modified, `<= 150` net non-test lines changed, `0` sealed baseline test violations.

## Deterministic Guardrails (`GR-001`..`GR-010v2`, `STOP-003` — Enforced by `@hkbank/opencode-foss-guardrail` & `cli.mjs ci-gate`)
- `GR-001`: Block manifest/source edits before `BASELINE_LOCKED`.
- `GR-002`: Block editing/deleting sealed baseline test files.
- `GR-003`: Block test-skip flags (`-DskipTests`, `--no-verify`, etc.) and destructive git commands.
- `GR-004`: Block reading/leaking secrets, keystores (`*.p12`, `*.jks`, `.env`), or credentials.
- `GR-005`: Track and enforce minimal-impact diff blast-radius budget (`<= 5` non-test files, `<= 150` net lines).
- `GR-006`: Append every tool call & guardrail verdict to `.foss-remediator/audit-log.jsonl`.
- `GR-007`: Block Track D major-upgrade edits until `impactAssessed` is recorded.
- `GR-008`: Block Track E no-fix code edits until `humanApprovedPlan: true` is recorded.
- `GR-009`: Block manifest edits targeting versions with `< 3` months remaining OSS EOL.
- `GR-010v2`: Block static/boilerplate test templates (`STATIC_TEMPLATE_FORBIDDEN`) and require LLM-synthesized, call-site-traceable tests carrying 6-tag structured developer rationale comments (`CVE`, `Call-Site`, `Return-Contract`, `Failure-Mode`, `Principles`, `Rationale`), call-site-scoped confidence `>= 80%`, `P12` call-site mutant kill, and clean 8-check `cli.mjs ci-gate` (`CI-GATE-01`..`CI-GATE-08`) behavioral parity.
- `STOP-003`: Block marking any static-only or failed-build remediation as `prReady`; every application requires real native build + test execution evidence (`buildStatus`, `buildVerified`, log paths).
