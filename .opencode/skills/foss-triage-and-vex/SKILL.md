---
name: foss-triage-and-vex
description: Context-efficient reachability analysis, SemVer minor-first and >=3-month EOL target selection, and OpenVEX v0.2.0 emission.
---

# FOSS Triage, Reachability & OpenVEX Procedure

1. **Index First, Never Bulk-Read:** Call `foss-repo-map` (`action: "build"`) to build `.foss-remediator/repo-map.json`, then load the ecosystem supplement (`adapters/<ecosystem>/SKILL-SUPPLEMENT.md`).
2. **Parallel External Search & Multi-Nexus Triage:** Query reliable external CVE fix sources (**OSV.dev**, **NVD**, **CISA KEV**, **FIRST EPSS**, plus **Sonatype IQ** with 10s automatic external failover and zero hardcoded IQ URLs) **in parallel**, then triage concurrently against **all available internal/multiple Nexus registries** (`--nexus-urls` / `NEXUS_URLS`). Call `foss-sca` (`action: "triage-repo"`) to normalize findings, cross-match installed versions, and compute KEV + EPSS + CVSS priority.
3. **Verify Reachability Fail-Closed (5-Layer Engine):**
   - Query `foss-repo-map` (`action: "slice"`, `cveId`, `maxTokens: 1500`) to inspect ONLY relevant call sites and reaching HTTP/CLI endpoints.
   - Non-code runtime configs/templates (Spring XML/YAML/SPI, Jinja2 HTML), cross-file wrappers, dynamic loaders, framework auto-config, and Maven `<parent>` / `<scope>import</scope>` BOMs always fail closed (never false `UNREACHABLE`). KEV/deserialization CVEs on imported libraries require Layer 5 runtime zero-load proof (`--runtime-trace`) before Track A OpenVEX is permitted.
4. **Enforce SemVer Minor-First & ≥ 3-Month EOL Horizon:**
   - Reject any target version with `< 90` days remaining OSS support (`GR-009`).
   - Route deterministically:
     - **Track A (`OPENVEX_NOT_AFFECTED`):** Used package, 0 reachable vulnerable symbol sites → invoke `foss-vex` (`justification: "vulnerable_code_not_in_execute_path"`) with exact `file:line` references. Zero code edits.
     - **Track B (`DEAD_DEPENDENCY_REMOVAL`):** 0 package references and 0 transitive dependents → queue for Phase 2 baseline lock + removal.
     - **Track C (`MINOR_OR_PATCH_UPGRADE`):** Same-major EOL-safe fix exists → select latest same-major version.
     - **Track D (`MAJOR_UPGRADE_DEEP_DIVE`):** Fix requires major jump → invoke `foss-impact` to generate `COVERAGE_IMPACT_AND_TEST_PROPOSAL.md` (`IMPACT_ASSESSED`).
     - **Track E (`NO_FIX_REMEDIATION_PLAN`):** No EOL-safe upstream fix exists → invoke `foss-impact` to generate 5-option `REMEDIATION_PLAN_PROPOSAL.md` and stop at `PROPOSAL_READY`.
