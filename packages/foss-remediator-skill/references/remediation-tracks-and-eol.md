# Remediation Tracks, SemVer Minor-First & >= 3-Month EOL Horizon

## 5-Track Routing Matrix

| Tier / Track | Trigger Condition | Action | Code Edits |
| :--- | :--- | :--- | :---: |
| **Track A (`OPENVEX_NOT_AFFECTED`)** | Static call-graph & symbol trace proves 0 reachable paths to vulnerable symbol(s). | Issue OpenVEX v0.2.0 (`not_affected`, `vulnerable_code_not_in_execute_path`). | **0** |
| **Track B (`DEAD_DEPENDENCY_REMOVAL`)** | 0 source imports/refs AND 0 transitive dependents in dependency graph. | Seal baseline bootstrap/smoke test, remove dead dependency, verify clean build. | Manifest only |
| **Track C (`MINOR_OR_PATCH_UPGRADE`)** | Same-major fixed version exists with `>= 90` days remaining OSS EOL. | Lock baseline, bump to latest EOL-safe same-major version, verify exploit PoC & rescan. | Minimal (`<= 5` files) |
| **Track D (`MAJOR_UPGRADE_DEEP_DIVE`)** | Only major-version jump fixes CVE (or current major line is `< 90` days from EOL). | Mandatory Phase 1.5 impact deep-dive (`GR-007`) + 6-dimension confidence test generation + baseline seal before editing. | Localized (`<= 5` files) |
| **Track E (`NO_FIX_REMEDIATION_PLAN`)** | No upstream fix even at latest version, or all fixed versions have `< 90` days EOL. | Emit 5-option architectural proposal + wire-contract/removal-proof test scaffold; **pause at `PROPOSAL_READY` (`GR-008`)** for Architect/AppSec approval. | **0 until signed off** |

## Imminent-EOL Rejection Rule (`GR-009`)
- Every candidate version is checked against `eol-lifecycle.json` (and configurable `--min-eol-months`, default `3` = `90` days).
- Example: Spring Boot `4.0.x` with `< 3` months remaining OSS support is deterministically rejected in favor of `4.1.x`.
