---
name: foss-triage-and-vex
description: Context-efficient reachability analysis, SemVer minor-first and >=3-month EOL target selection, and OpenVEX v0.2.0 emission.
---

# FOSS Triage, Reachability & OpenVEX Procedure

1. **Index First, Never Bulk-Read:** Call `foss-repo-map` (`action: "build"`) to build `.foss-remediator/repo-map.json`, then load the ecosystem supplement (`adapters/<ecosystem>/SKILL-SUPPLEMENT.md`).
2. **Ingest & Enrich:** Call `foss-sca` (`action: "triage-repo"`). This normalizes CI CSV / CycloneDX / OSV / Trivy / SARIF findings, cross-matches installed versions against live inventory, and evaluates KEV + EPSS + CVSS priority.
3. **Verify Reachability Conservatively:**
   - Query `foss-repo-map` (`action: "slice"`, `cveId`, `maxTokens: 1500`) to inspect ONLY relevant call sites and reaching HTTP/CLI endpoints.
   - Check reflection and framework config sinks. If vulnerable symbol metadata is missing for a referenced package, treat it as `POTENTIALLY_REACHABLE` (never false `UNREACHABLE`).
4. **Enforce SemVer Minor-First & ≥ 3-Month EOL Horizon:**
   - Reject any target version with `< 90` days remaining OSS support (`GR-009`).
   - Route deterministically:
     - **Track A (`OPENVEX_NOT_AFFECTED`):** Used package, 0 reachable vulnerable symbol sites → invoke `foss-vex` (`justification: "vulnerable_code_not_in_execute_path"`) with exact `file:line` references. Zero code edits.
     - **Track B (`DEAD_DEPENDENCY_REMOVAL`):** 0 package references and 0 transitive dependents → queue for Phase 2 baseline lock + removal.
     - **Track C (`MINOR_OR_PATCH_UPGRADE`):** Same-major EOL-safe fix exists → select latest same-major version.
     - **Track D (`MAJOR_UPGRADE_DEEP_DIVE`):** Fix requires major jump → invoke `foss-impact` to generate `COVERAGE_IMPACT_AND_TEST_PROPOSAL.md` (`IMPACT_ASSESSED`).
     - **Track E (`NO_FIX_REMEDIATION_PLAN`):** No EOL-safe upstream fix exists → invoke `foss-impact` to generate 5-option `REMEDIATION_PLAN_PROPOSAL.md` and stop at `PROPOSAL_READY`.
