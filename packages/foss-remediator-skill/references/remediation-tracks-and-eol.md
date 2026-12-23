# Remediation Tracks, SemVer Minor-First & >= 3-Month EOL Horizon

## 5-Track Routing Matrix

| Tier / Track | Trigger Condition | Action | Code Edits |
| :--- | :--- | :--- | :---: |
| **Track A (`OPENVEX_NOT_AFFECTED`)** | Static call-graph & symbol trace proves 0 reachable paths to vulnerable symbol(s). | Issue OpenVEX v0.2.0 (`not_affected`, `vulnerable_code_not_in_execute_path`). | **0** |
| **Track B (`DEAD_DEPENDENCY_REMOVAL`)** | 0 source imports/refs AND 0 transitive dependents in dependency graph. | Seal baseline bootstrap/smoke test, remove dead dependency, verify clean build. | Manifest only |
| **Track C (`MINOR_OR_PATCH_UPGRADE`)** | Same-major fixed version exists with `>= 90` days remaining OSS EOL. | Lock baseline, bump to latest EOL-safe same-major version, verify exploit PoC & rescan. | Minimal (`<= 5` files) |
| **Track D (`MAJOR_UPGRADE_DEEP_DIVE`)** | Only major-version jump fixes CVE (or current major line is `< 90` days from EOL). | Mandatory Phase 1.5 impact deep-dive (`GR-007`) + 6-dimension confidence test generation + baseline seal before editing. | Localized (`<= 5` files) |
| **Track E (`NO_FIX_REMEDIATION_PLAN`)** | No upstream fix even at latest version, or all fixed versions have `< 90` days EOL. | Emit 5-option architectural proposal + wire-contract/removal-proof test scaffold; **pause at `PROPOSAL_READY` (`GR-008`)** for Architect/AppSec approval. | **0 until signed off** |

## Internal Sonatype IQ REST->CLM Fallback, Multi-Nexus Triage & Adaptive Parallelism
- **Sonatype IQ REST API First -> Mandatory `clm-maven-plugin:evaluate` Build Fallback:** Query internal Sonatype IQ REST API v2 first; whenever REST retrieval fails, errors, times out, or lacks a fresh report, **automatically fall back to running `com.sonatype.clm:clm-maven-plugin:evaluate`** (Maven) or `nexus-iq-cli` (non-Maven) to generate the Sonatype IQ report (post-remediation rescans ALWAYS run live `clm-maven-plugin:evaluate` / CLI).
- **Zero-Loss Tier 1 Minor-Fix Triage:** Harvest all IQ remediation fields (`next-non-failing`, `next-no-violations`, `suggestedVersionChanges`, per-issue fixed ranges), backfill parent-managed Maven versions before track routing, and consult OSV.dev / NVD / CISA KEV / FIRST EPSS whenever IQ is unreachable (`> 10s`), lacks a fix, or suggests only a higher major line—ensuring every EOL-safe same-major minor/patch fix reliably surfaces in **Tier 1 Quick Wins**.
- **All-Internal-Nexus Exhaustion, Exact-Version Double-Check & Record-Only External Fix Version + URL:** Query **ALL configured & repo-discovered internal Nexus / Artifactory registries** (`--nexus-urls` / `NEXUS_URLS`, `Agent.md` `nexus_urls`, `pom.xml` `<repositories>`, `~/.m2/settings.xml`, `.npmrc`, `pip.conf`) concurrently (merging `maven-metadata.xml` whenever REST search is empty or pagination-truncated, matching Maven qualifiers like `.Final`, and fail-safe excluding any version quarantined in *any* corporate Nexus Firewall). **ONLY when NO internal fix version exists across ALL internal Nexus / Artifactory servers**, try best-effort to find an external fix version through reliable sources (OSV.dev, NVD, GitHub Advisories, public upstream registries: Maven Central, npmjs, PyPI, pkg.go.dev, NuGet, crates.io, RubyGems, Packagist), **double-check that exact version across EVERY configured internal Nexus server** (promoting it back to an internal fix if ANY internal server hosts it non-quarantined!), and otherwise **RECORD ONLY both `externalFixVersion` and clickable `externalFixUrl`** plus internal-Nexus exhaustion status (`confirmedAbsentInAllInternal` / `unreachableRegistries`) across `DEEP_DIVE.md`, `TIER_3_TRACK_E_NOFIX_EOL_REPORT.md`, and Excel `.xlsx` CVE breakdowns — **NEVER apply an external fix version to manifests or source code** (skip external lookup whenever an internal fix already exists).
- **Multi-Level Parent-BOM-Aware Parallelism & Inheritance:** Run all applications in full parallel (`PARALLEL_SINGLE_WAVE`) when 0 intra-portfolio Parent/Grandparent BOM dependencies exist; automatically switch to **Adaptive DAG Waves (`ADAPTIVE_DAG_WAVES`)** when direct Parent or multi-level Grandparent BOM edges exist. Within a Java repo, resolve multi-level `<parent>` chains (`leaf -> sub-parent -> root -> squad -> corp -> OSS`, up to 12 levels, closest-first precedence with local `<relativePath>` & `<activeByDefault>` profiles), upgrade `<parent>` / imported BOMs first (Pass 1) with recursive multi-module stale-override scrubbing, never detach corporate/grandparent POMs, and fail closed to Rank-1 child `<dependencyManagement>` whenever an intermediate parent uses an opaque imported BOM, literal pin, or is unresolved.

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

