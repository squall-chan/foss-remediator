# Built-In Zero-Dependency CLI Helpers

This directory ships **6 lightweight, zero-dependency, single-repo Node.js (`>= 20`) CLI helpers** (plus shared `lite-utils.mjs`) so deterministic scanning, parallel internal registry triage, Tier-1 manifest remediation, guardrail/mutation verification, 3-tier + separate external-tier PR packaging, and OpenCode v1/v2 installation run at **`0` extra LLM tokens** with zero external npm dependencies, zero database, and zero plugins.

## Script Reference

| Script | Phase | What It Automates Deterministically (`0` Extra LLM Tokens) | Scope & Notes |
| :--- | :---: | :--- | :--- |
| **`lite-scan.mjs`** | Phase 0 / 1 / 1.5 | Auto-detects & parses all **9 ecosystems** (Maven, Gradle, Node/npm + `package-lock.json`, Python `requirements.txt` + `pyproject.toml`, Go, .NET, Rust, Ruby, PHP), resolves **N-level Maven `<parent>` chains** (up to 12 levels via `<relativePath>` + local `~/.m2/repository` + recursive `<modules>` + `${revision}` + Spring Boot 2.x/JDK `< 17` guard), runs **1-pass multi-CVE batch scanning** (`--triage-json` / `--packages`) with `.foss-remediator/scan-cache.json`, and extracts call-site anatomy (`enclosingMethod`, `returnBinding`, `downstreamReturnUsage`, `caughtExceptions`, `reachingEndpoints`, 1-hop `directCallers`, structural `blastScore`, `±12`-line snippets, `testExemplar`, and curated Track D failure-mode hints). | Single-repo scan; flags unresolved external corporate parents for `./mvnw help:effective-pom`. |
| **`lite-triage.mjs`** | Phase 1 | Parses Sonatype IQ JSON, CSV, **Trivy JSON, OSV-Scanner JSON, CycloneDX SBOM JSON, and SARIF JSON**; captures full Sonatype IQ security advisories & `iqMinFixVersion`; backfills Maven `managed` versions from `lite-scan.mjs`; probes **ALL** configured & discovered internal Nexus/Artifactory registries (`--nexus-urls`, `NEXUS_URLS`, `Agent.md`, `pom.xml`, `.npmrc`, `pip.conf`) concurrently with single-flight deduplication and fail-safe quarantine checks; enforces real **`>= 90d` OSS EOL (`endoflife.date`, 24h cache)** + **72h release-age cooldown (KEV auto-bypass)**; and **ONLY when latest internal versions cannot meet the advisory minimum** queries OSV.dev + double-checks every internal Nexus server before recording all 8 version/URL columns + `externalTierCategory` strictly record-only (`selectedVersion: null`). | Bounded concurrency (`--concurrency 6`); supports `--offline`, `--no-eol`, and `--no-cooldown`. |
| **`lite-remediate.mjs`** | Phase 3 | Deterministic `0`-token **Tier-1 Quick-Win manifest bumper** for Maven `pom.xml` (root + local `<modules>`), npm `package.json`, pip `requirements.txt`, Go `go.mod`, Rust `Cargo.toml`, and .NET `*.csproj`. Hard-refuses unless `.foss-remediator/baseline-seal.sha256` verifies intact (`GR-001`/`GR-002`), refuses `externalFixRecordOnly` items, refuses `<parent>` edits, applies only Tier-1 Track B removals & Track C minor/patch bumps, and runs instant post-edit syntax verification with atomic rollback on parse error. | Supports `--dry-run`; Track D Major & Track E stay under LLM/HITL control. |
| **`lite-gate.mjs`** | Phase 2 / 3 / 4 | Cross-platform `seal` / `verify-seal` (`GR-002`), `audit-tests` (`GR-010v2`, 8-ecosystem target-library mock detection, and `6`-tag comment checks), `check-blast` (`GR-005` counting tracked diffs + untracked non-test files + `<parent>` & external-only guards), sub-second `syntax-check`, automated **`mutate-check` (`P12` byte-exact `try/finally` rollback)**, streaming **`verify-build`** (sanitized env `GR-004`, manual scoped `--java-home`/`--node-home`/`--python-home`/etc., `< 2s` Nexus `403`/`401` early-abort, adaptive `1.5× -> 2.0×` rolling timeout, `runtimeMismatch` diagnosis, `GR-003`, `STOP-003`), and 1-command **`verify-all`** (`CI-GATE-01`..`09`). | Pair with `opencode.json` shell denies and `@foss-review-summarizer`. |
| **`lite-package.mjs`** | Phase 5 | `export-tier`: exports isolated `tier-1-quick-wins/`, `tier-2-track-d-major/`, `tier-3-track-e-nofix-eol/`, plus separate record-only **`quick-wins-external/`** and **`track-D-external/`** folders with **table-format structured change explanations in every report & `PR_DESCRIPTION.md`**, `REPO_TIERED_REMEDIATION_GUIDE.md`, `manifest.sha256`, 8-column `{repoSlug}-cve-breakdown.md`/`.csv`, and strict `--tier2-ref` Tier 3 exclusion; `emit-vex`: standards-compliant **OpenVEX v0.2.0** JSON; `archive`: verified `tar.xz` -> `tar.gz` -> pure-Node POSIX USTAR `.tar.gz` fallback cleanup (**verified in-memory without writing any `archive.sha256` sidecar**). | 100% cross-platform including Windows hosts without native `tar`. |
| **`lite-install.mjs`** | Setup | Cross-version **OpenCode v1 (`agent/`/`command/`) vs. v2 (`agents/`/`commands/`)** installer (`--mode global|project`, `--opencode-version auto|v1|v2`), non-destructively merging `opencode.json` safety rules and updating `.git/info/exclude` for project installs with `0` plugins installed. | Safe on Windows, macOS, and Linux (`--dry-run` supported). |

## Quick Copy-Paste Commands

```bash
SCRIPTS=".opencode/skills/foss-remediator/scripts"

# Setup: Install globally for OpenCode v1 or v2 (auto-detected, zero plugins)
node "$SCRIPTS/lite-install.mjs" --mode global --opencode-version auto

# Phase 1: Triage SCA / IQ / Trivy / CycloneDX / SARIF report (parallel multi-Nexus + EOL + cooldown)
node "$SCRIPTS/lite-triage.mjs" --input iq-report.json --repo . --ecosystem java-maven --nexus-urls "$NEXUS_URLS" --out .foss-remediator/triage.json

# Phase 1 / 1.5: 1-pass multi-CVE repo scan (N-level Maven parents + call-site anatomy + failure hints)
node "$SCRIPTS/lite-scan.mjs" --repo . --triage-json .foss-remediator/triage.json --out .foss-remediator/scan.json

# Phase 2: Audit LLM-generated tests (GR-010v2), run P12 mutant check & seal baseline tests (GR-002)
node "$SCRIPTS/lite-gate.mjs" audit-tests --repo . --files src/test/java/PolicyLoaderCveTest.java --forbidden-mock snakeyaml
node "$SCRIPTS/lite-gate.mjs" mutate-check --repo . --file src/main/java/PolicyLoader.java --line 44 --cmd "./mvnw test -Dtest=PolicyLoaderCveTest"
node "$SCRIPTS/lite-gate.mjs" seal --repo . --files src/test/java/PolicyLoaderCveTest.java

# Phase 3-4: Apply Tier-1 Quick Wins deterministically (0 tokens) & run 1-command CI-GATE-01..09 verification
node "$SCRIPTS/lite-remediate.mjs" --repo . --triage-json .foss-remediator/triage.json
node "$SCRIPTS/lite-gate.mjs" verify-all --repo . --tier 1 --base foss-baseline --cmd "./mvnw test" --files src/test/java/PolicyLoaderCveTest.java --triage-json .foss-remediator/triage.json --forbidden-mock snakeyaml

# Phase 5: Emit OpenVEX, export internal + separate external tiers (table-format reports) & run verified archive cleanup (no archive.sha256 sidecar)
node "$SCRIPTS/lite-package.mjs" emit-vex --cve CVE-2024-0001 --package org.example:unused --out /workspace/my-app/tier-1-quick-wins/openvex.json
node "$SCRIPTS/lite-package.mjs" export-tier --repo . --tier 1 --base foss-baseline --out-root /workspace/my-app --triage-json .foss-remediator/triage.json --gate-json .foss-remediator/ci-gate-tier1.json --build-log .foss-remediator/tier-1-build.log
node "$SCRIPTS/lite-package.mjs" export-tier --repo . --tier quick-wins-external --out-root /workspace/my-app --triage-json .foss-remediator/triage.json
node "$SCRIPTS/lite-package.mjs" export-tier --repo . --tier track-D-external --out-root /workspace/my-app --triage-json .foss-remediator/triage.json
node "$SCRIPTS/lite-package.mjs" archive --workspace-dir /workspace/my-app
```
