# Built-In Zero-Dependency CLI Helpers

This directory ships **8 lightweight, zero-dependency Node.js (`>= 20`) CLI helpers** (plus shared `lite-utils.mjs`) so deterministic scanning, parallel internal registry triage, polyglot dynamic runtime resolution, Tier-1 manifest bumping & auto-recovery, public Track D codemods, guardrail/mutation verification, bounded local multi-repo batching, 3-tier + external-tier PR packaging, and OpenCode v1/v2 installation run at **`0` extra LLM tokens** with zero external npm dependencies, zero database, and zero plugins.

## Script Reference

| Script | Phase | What It Automates Deterministically (`0` Extra LLM Tokens) | Scope & Notes |
| :--- | :---: | :--- | :--- |
| **`lite-scan.mjs`** | Phase 0 / 1 / 1.5 | Auto-detects & parses all **9 ecosystems** (Maven, Gradle, Node/npm + lockfiles, Python, Go, .NET, Rust, Ruby, PHP), resolves **N-level Maven `<parent>` chains** (up to 12 levels + `~/.m2/repository` + `<modules>` + `${revision}` + Spring Boot 2.x/JDK `< 17` guard), runs **1-pass multi-CVE batch scanning** with local scan cache, and extracts call-site anatomy (`enclosingMethod`, `returnBinding`, `downstreamReturnUsage`, `reachingEndpoints`, 1-hop `directCallers`, `blastScore`, `±12`-line snippets, `testExemplar`, and Track D failure-mode hints). | Flags unresolved external corporate parents for `./mvnw help:effective-pom`. |
| **`lite-triage.mjs`** | Phase 1 | Parses Sonatype IQ JSON, CSV, **Trivy JSON, OSV-Scanner JSON, CycloneDX SBOM JSON, and SARIF JSON**; captures full Sonatype IQ advisories & `iqMinFixVersion`; backfills Maven `managed` versions; probes **ALL** internal Nexus/Artifactory URLs concurrently with single-flight deduplication; enforces `>= 90d` EOL (`endoflife.date`, 24h cache) + **72h cooldown (KEV bypass)**; records `candidateVersions` for minor-ladder recovery; and **ONLY when no internal version meets the advisory minimum** records all 8 version/URL columns + `externalTierCategory` strictly record-only (`selectedVersion: null`). | Supports `--concurrency`, `--offline`, `--no-eol`, `--no-cooldown`, and shared cross-repo `requestCache`. |
| **`lite-runtime.mjs`** | Phase 0 / 3 / 4 | Enforces 4-tier toolchain setup precedence (`USER_INSTRUCTION > REPO_CONFIG > AGENT_MD_SETUP_HINTS > HOST_DEFAULT`), caches host runtime discovery (5-min TTL) across **JDK, Node.js, Python, .NET, Go, Rust, Ruby, PHP**, outputs scoped per-subprocess env overlays (zero `process.env` mutation), and recommends Principle #15 SOTA fast build flags (`-T 1C`, `-o`, `--build-cache`, `--no-restore`, `GR-003`-safe). | Auto-invoked by `lite-gate.mjs verify-build` for 0-token polyglot runtime switching. |
| **`lite-remediate.mjs`** | Phase 3 | Deterministic `0`-token **Tier-1 Quick-Win manifest bumper** (`pom.xml` + cohesive Maven family sibling sync for Jackson/Netty/Spring/Logback/SLF4J/JUnit/gRPC/Jetty/OkHttp, `package.json`, `requirements.txt`, `go.mod`, `Cargo.toml`, `*.csproj`), **`--codemod`** deterministic Tier-0.5 public Track D codemods (SnakeYAML 2.x, Pydantic v2, Werkzeug 3.x, urllib3 2.x), and **`--auto-recover`** 0-token **Minor-Version Compatibility Ladder** + **$O(\log N)$ Binary-Search Batch Bisect (`PIVOT_SPLIT_BATCH`)** to isolate breaking CVEs and preserve all clean Quick Wins. | Hard-refuses unsealed repos (`GR-001/002`), `externalFixRecordOnly` items, and `<parent>` edits; instant syntax rollback. |
| **`lite-gate.mjs`** | Phase 2 / 3 / 4 | Cross-platform `seal` / `verify-seal` (`GR-002`), `audit-tests` (`GR-010v2`, 8-ecosystem mock checks, 6-tag comments), `check-blast` (`GR-005` tracked + untracked files + `<parent>` & external-only guards), sub-second `syntax-check`, automated **`mutate-check` (`P12` byte-exact rollback)**, streaming **`verify-build`** (sanitized env `GR-004`, `< 2s` 403/401 early-abort, **0-token polyglot runtime auto-switch**, **2-stage `--fast-cmd` -> full `--cmd` certification**, adaptive timeout `1.5× -> 2.0×` up to `60m`, `GR-003`, `STOP-003`), and 1-command **`verify-all`** (`CI-GATE-01`..`09`). | Pair with `opencode.json` shell denies and `@foss-review-summarizer`. |
| **`lite-package.mjs`** | Phase 5 | `export-tier`: exports isolated `tier-1-quick-wins/`, `tier-2-track-d-major/`, `tier-3-track-e-nofix-eol/`, plus dedicated record-only **`quick-wins-external/`** and **`track-D-external/`** folders with **table-format structured change explanations across every report & `PR_DESCRIPTION.md`**, `REPO_TIERED_REMEDIATION_GUIDE.md`, `manifest.sha256`, 8-column `{repoSlug}-cve-breakdown.md`/`.csv`, and strict `--tier2-ref` Tier 3 exclusion; `emit-vex`: **OpenVEX v0.2.0** JSON; `archive`: verified `tar.xz` -> `tar.gz` -> pure-Node `.tar.gz` cleanup (in-memory verified, **zero `archive.sha256` sidecar file written**). | 100% cross-platform including Windows hosts without native `tar`. |
| **`lite-batch.mjs`** | Multi-Repo | Bounded local parallel multi-repo runner (`--repos` / `--repos-csv`, `--concurrency 2..4`) with **Parent-POM-first topological wave sorting** (`Wave 0` shared parents -> `Wave 1+` consumers), shared cross-repo single-flight Nexus/EOL cache, and strictly factual table-format `BATCH_REMEDIATION_SUMMARY.md` (zero guessed RAG/Value Streams). | Zero database, zero background daemon, zero plugins. |
| **`lite-install.mjs`** | Setup | Cross-version **OpenCode v1 (`agent/`/`command/`) vs. v2 (`agents/`/`commands/`)** installer (`--mode global|project`, `--opencode-version auto|v1|v2`), non-destructively merging `opencode.json` safety rules and updating `.git/info/exclude` for project installs with `0` plugins installed. | Safe on Windows, macOS, and Linux (`--dry-run` supported). |

## Quick Copy-Paste Commands

```bash
SCRIPTS=".opencode/skills/foss-remediator/scripts"

# Setup: Install globally for OpenCode v1 or v2 (auto-detected, zero plugins)
node "$SCRIPTS/lite-install.mjs" --mode global --opencode-version auto

# Phase 0: Resolve polyglot runtime (JDK/Node/Python/.NET/Go/Rust) & SOTA fast build command
node "$SCRIPTS/lite-runtime.mjs" --repo . --ecosystem node-npm --user-instructions "Use Node 22"

# Phase 1: Triage SCA / IQ / Trivy / CycloneDX / SARIF report (parallel multi-Nexus + EOL + cooldown)
node "$SCRIPTS/lite-triage.mjs" --input iq-report.json --repo . --ecosystem java-maven --nexus-urls "$NEXUS_URLS" --out .foss-remediator/triage.json

# Phase 1 / 1.5: 1-pass multi-CVE repo scan (N-level Maven parents + call-site anatomy + failure hints)
node "$SCRIPTS/lite-scan.mjs" --repo . --triage-json .foss-remediator/triage.json --out .foss-remediator/scan.json

# Phase 2: Audit LLM tests (GR-010v2), run P12 mutant check & seal baseline tests (GR-002)
node "$SCRIPTS/lite-gate.mjs" audit-tests --repo . --files src/test/java/PolicyLoaderCveTest.java --forbidden-mock snakeyaml
node "$SCRIPTS/lite-gate.mjs" mutate-check --repo . --file src/main/java/PolicyLoader.java --line 44 --cmd "./mvnw test -Dtest=PolicyLoaderCveTest"
node "$SCRIPTS/lite-gate.mjs" seal --repo . --files src/test/java/PolicyLoaderCveTest.java

# Phase 3-4: Apply Tier-1 Quick Wins with 0-token auto-recovery (minor ladder + batch bisect), or apply public Track D codemod
node "$SCRIPTS/lite-remediate.mjs" --repo . --triage-json .foss-remediator/triage.json --auto-recover --ecosystem java-maven --cmd "./mvnw test -T 1C"
node "$SCRIPTS/lite-remediate.mjs" --repo . --codemod snakeyaml --dry-run
node "$SCRIPTS/lite-gate.mjs" verify-all --repo . --tier 1 --base foss-baseline --cmd "./mvnw test" --files src/test/java/PolicyLoaderCveTest.java --triage-json .foss-remediator/triage.json --forbidden-mock snakeyaml

# Phase 5: Emit OpenVEX, export internal + separate external tiers (table-format reports) & run verified archive cleanup (no archive.sha256 sidecar)
node "$SCRIPTS/lite-package.mjs" emit-vex --cve CVE-2024-0001 --package org.example:unused --out /workspace/my-app/tier-1-quick-wins/openvex.json
node "$SCRIPTS/lite-package.mjs" export-tier --repo . --tier 1 --base foss-baseline --out-root /workspace/my-app --triage-json .foss-remediator/triage.json --gate-json .foss-remediator/ci-gate-tier1.json --build-log .foss-remediator/tier-1-build.log
node "$SCRIPTS/lite-package.mjs" export-tier --repo . --tier quick-wins-external --out-root /workspace/my-app --triage-json .foss-remediator/triage.json
node "$SCRIPTS/lite-package.mjs" export-tier --repo . --tier track-D-external --out-root /workspace/my-app --triage-json .foss-remediator/triage.json
node "$SCRIPTS/lite-package.mjs" archive --workspace-dir /workspace/my-app

# Multi-Repo Squad Batch: Parent-POM-first local parallel waves with shared single-flight Nexus cache
node "$SCRIPTS/lite-batch.mjs" --repos ../corp-parent,../svc-a,../svc-b --concurrency 3 --nexus-urls "$NEXUS_URLS" --out-dir /workspace/batch-summary
```
