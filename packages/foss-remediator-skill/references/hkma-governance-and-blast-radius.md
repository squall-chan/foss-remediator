# HKMA Governance, Blast Radius Scoring & Deterministic Guardrails

## Regulatory Alignment
- **HKMA SPM TM-G-1 (General Principles for Technology Risk Management):** Change-controlled minimal-impact patches, pre/post deterministic verification, rollback checkpoints, and CAB sign-off.
- **HKMA SPM TM-C-1 / C-RAF (Cyber Resilience Assessment Framework):** SBOM inventory, call-graph reachability proof, OpenVEX v0.2.0 attestations, EOL risk elimination, and tamper-evident audit trails.

## Structural Blast Radius vs. Diff Blast Radius
- **Structural Blast Score:** `(4 × DirectCallers) + (1 × TransitiveCallers) + (2 × ReachingEndpoints) + (2 × FrameworkCoConsumers) + SinkBase`
  - `LOW` (`<= 4`), `MEDIUM` (`<= 12`), `HIGH` (`<= 24`), `CRITICAL` (`> 24`).
- **Change-Set Diff Blast Budget (`GR-005`):** `<= 5` non-test files modified, `<= 150` net non-test lines changed, `0` sealed baseline test violations.

## Deterministic Guardrails (`GR-001`..`GR-009` — Enforced by `@hkbank/opencode-foss-guardrail`)
- `GR-001`: Block manifest/source edits before `BASELINE_LOCKED`.
- `GR-002`: Block editing/deleting sealed baseline test files.
- `GR-003`: Block test-skip flags (`-DskipTests`, `--no-verify`, etc.) and destructive git commands.
- `GR-004`: Block reading/leaking secrets, keystores (`*.p12`, `*.jks`, `.env`), or credentials.
- `GR-005`: Track and enforce minimal-impact diff blast-radius budget.
- `GR-006`: Append every tool call & guardrail verdict to `.foss-remediator/audit-log.jsonl`.
- `GR-007`: Block Track D major-upgrade edits until `impactAssessed` is recorded.
- `GR-008`: Block Track E no-fix code edits until `humanApprovedPlan: true` is recorded.
- `GR-009`: Block manifest edits targeting versions with `< 3` months remaining OSS EOL.
