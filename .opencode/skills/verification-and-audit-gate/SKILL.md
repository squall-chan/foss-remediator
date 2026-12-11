---
name: verification-and-audit-gate
description: Execute the 5 deterministic verification oracles and emit HKMA TM-G-1 / C-RAF compliance evidence bundles and HITL PR descriptions.
---

# Deterministic Verification & HKMA Audit Gate

Never trust self-attestation. Every CVE must pass all 5 deterministic oracles before transitioning to `VERIFIED` -> `EVIDENCE_READY`:

1. **Oracle 1 — Build & Existing Tests:** Clean compile and full test suite pass with zero skip flags (`GR-003` blocks `-DskipTests`, `--no-verify`).
2. **Oracle 2 — Golden Master Parity:** Run `foss-golden-master` (`action: "diff"`) comparing sealed `baseline.json` against post-remediation `candidate.json`. Must produce `matched: true` (`0` unexpected diffs).
3. **Oracle 3 — CVE Exploit Regression Proof:** Run test suite with exploit verification enabled (e.g., `-Dfoss.verify.exploits=true`) proving the vulnerable attack vector is blocked.
4. **Oracle 4 — Post-Fix Dependency & Transitive Conflict Rescan:** Re-run dependency inventory confirming the vulnerable package version is removed or `>= fixedVersion` (or covered by valid OpenVEX v0.2.0) with no unresolved co-consumer conflict.
5. **Oracle 5 — Blast-Radius & Test-Integrity Audit:** Call `foss-audit` (`action: "blast-radius"`) confirming `passed: true`, `sealedViolations: 0`, and non-test diff within policy budget.

## Evidence Bundle & Mandatory HITL Stop
- Call `foss-audit` (`action: "bundle-evidence"`) to write `.foss-remediator/evidence/<cve-id>/{bundle.json,SUMMARY.md,PR_DESCRIPTION.md}`.
- Call `foss-audit` (`action: "session-summary"`) when completing a multi-CVE repo run.
- Present the concise diff stat, oracle summary, OpenVEX/Proposal paths, and stop cleanly for Human-in-the-Loop PR review and CAB approval.
