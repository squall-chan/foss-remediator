# Remediation Tracks, SemVer Minor-First & >= 3-Month EOL Horizon

## 5-Track Routing Matrix

| Tier / Track | Trigger Condition | Action | Code Edits |
| :--- | :--- | :--- | :---: |
| **Track A (`OPENVEX_NOT_AFFECTED`)** | Static call-graph & symbol trace proves 0 reachable paths to vulnerable symbol(s). | Issue OpenVEX v0.2.0 (`not_affected`, `vulnerable_code_not_in_execute_path`). | **0** |
| **Track B (`DEAD_DEPENDENCY_REMOVAL`)** | 0 source imports/refs AND 0 transitive dependents in dependency graph. | Seal baseline bootstrap/smoke test, remove dead dependency, verify clean build. | Manifest only |
| **Track C (`MINOR_OR_PATCH_UPGRADE`)** | Same-major fixed version exists with `>= 90` days remaining OSS EOL. | Lock baseline, bump to latest EOL-safe same-major version, verify exploit PoC & rescan. | Minimal (`<= 5` files) |
| **Track D (`MAJOR_UPGRADE_DEEP_DIVE`)** | Only major-version jump fixes CVE (or current major line is `< 90` days from EOL). | Mandatory Phase 1.5 impact deep-dive (`GR-007`) + 6-dimension confidence test generation + baseline seal before editing. | Localized (`<= 5` files) |
| **Track E (`NO_FIX_REMEDIATION_PLAN`)** | No upstream fix even at latest version, or all fixed versions have `< 90` days EOL. | Emit 5-option architectural proposal + wire-contract/removal-proof test scaffold; **pause at `PROPOSAL_READY` (`GR-008`)** for Architect/AppSec approval. | **0 until signed off** |

## Parallel Intel, Multi-Nexus Triage & Adaptive Parallelism
- **Parallel External Reliable Search First:** Deduplicate CVEs and query **OSV.dev**, **NVD**, **CISA KEV**, and **FIRST EPSS** in parallel for efficiency (and auto-failover within 10s if Sonatype IQ is unreachable; zero hardcoded IQ URLs).
- **Multi-Nexus Triage:** Query all available internal/multiple Nexus or Artifactory registries (`--nexus-urls` / `NEXUS_URLS`) concurrently, merging available versions while fail-safe excluding any version quarantined in *any* corporate Nexus Firewall.
- **Parent-BOM-Aware Parallelism:** Run all applications in full parallel (`PARALLEL_SINGLE_WAVE`) when 0 intra-portfolio Parent BOM dependencies exist; automatically switch to **Adaptive DAG Waves (`ADAPTIVE_DAG_WAVES`)** when Parent POM / imported BOM dependencies exist. Within a Java repo, upgrade `<parent>` / imported BOMs first (Pass 1) so child CVEs subsume cleanly without redundant overrides.

## Imminent-EOL Rejection Rule (`GR-009`)
- Every candidate version is verified against remaining OSS support (default `--min-eol-months 3` = `90` days): check the harness EOL catalog when attached, or query `https://endoflife.date/api/<product>.json` / vendor release schedules directly in Standalone Mode.
- Example: Spring Boot `4.0.x` with `< 3` months remaining OSS support is deterministically rejected in favor of `4.1.x`.

## 3-Tier PR-Ready Delivery & Fixing-Tiering Isolation (`/workspace/{repoSlug}`)

Per-repository PR-ready packages follow strict fixing-tiering prioritization (`Tier 1 -> Tier 2 -> Tier 3`) with reports and isolated build logs placed **outside** each `pr-package/` folder:

| Tier | Output Folder | Included Fixes & Isolation Rule | Outside Report & Build Log |
| :--- | :--- | :--- | :--- |
| **Tier 1 (Quick Wins)** | `tier-1-quick-wins/` | Dead dependency removals (Track B) + Minor/Patch upgrades (Track C) + OpenVEX (Track A) ONLY. | `TIER_1_QUICK_WINS_REPORT.md` (FQN \| Type \| Upgrade \| Change table) + `tier-1-build.log` |
| **Tier 2 (Major Upgrades)** | `tier-2-track-d-major/` | **ALL Tier 1 fixes** + Track D Major upgrades, retired-method code adaptations, Confluence architecture context & richly commented SOTA tests. | `TIER_2_TRACK_D_MAJOR_REPORT.md` + `tier-2-build.log` |
| **Tier 3 (No-Fix / EOL)** | `tier-3-track-e-nofix-eol/` | **ALL Tier 1 fixes** + Track E context-specific Remove/Replace analysis, interim virtual patches & seam tests (**strictly EXCLUDES Tier 2**). | `TIER_3_TRACK_E_NOFIX_EOL_REPORT.md` + `tier-3-build.log` |

