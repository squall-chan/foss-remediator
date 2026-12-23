# Built-In Zero-Dependency CLI Helpers

This directory ships **4 lightweight, zero-dependency, single-repo Node.js (`>= 20`) CLI helpers** (plus shared `lite-utils.mjs`) so deterministic scanning, triage, guardrail checks, and 3-tier PR packaging run at **`0` extra LLM tokens** with zero external npm dependencies, zero database, and zero plugins.

## Script Reference

| Script | Phase | What It Automates Deterministically (`0` Extra LLM Tokens) | Scope & Notes |
| :--- | :---: | :--- | :--- |
| **`lite-scan.mjs`** | Phase 0 / 1 / 1.5 | Auto-detects 9 ecosystems, parses manifests + 1–2 level local Maven `<parent>` / `<modules>`, scans Layer 1–3 fail-closed reachability (source + XML/YAML/SPI + dynamic guards), extracts `±12`-line call-site snippets (`>>>` markers) & 1 test exemplar. | Single-repo stateless scan; flags multi-level external corporate parents for `./mvnw help:effective-pom`. |
| **`lite-triage.mjs`** | Phase 1 | Reads local SCA CSV / Sonatype IQ exported JSON, extracts canonical `iqMinFixVersion` / `iqMinSameMajorFixVersion` from all IQ signals, backfills Maven `managed` versions from `lite-scan.mjs`, checks **ALL** configured internal `--nexus-urls` / `NEXUS_URLS` / `Agent.md` / `pom.xml` registries, **never falsely reports "no-fix internal"** when an internal IQ minimum fix is not quarantined/confirmed-absent everywhere, and **ONLY when truly no internal minimum fix exists** queries OSV.dev + double-checks that exact version across every internal Nexus server before strictly recording `externalFixVersion` + clickable `externalFixUrl` (`externalFixRecordOnly: true`) + `internalNexusExhaustion` proof. | Single-repo sequential execution across all configured internal Nexus URLs; supports `--offline` for air-gapped networks. |
| **`lite-gate.mjs`** | Phase 2 / 3 / 4 | Cross-platform (Windows/macOS/Linux) `seal` & `verify-seal` (`GR-002`), `audit-tests` (`GR-010v2` static-template/tautology/target-mock/`6`-tag comment checks), `check-blast` (`GR-005` `<=5` files / `<=150` lines + corporate `<parent>` detachment guard + zero external-only fix guard), and `verify-build` (`GR-003` skip-flag block, `20m` timeout, `tier-*-build.log`, Nexus `403`/`401` detection, `STOP-003` `testsExecuted >= 1`). | On-demand CLI checks; pair with `opencode.json` shell denies and pre-merge reviewer check. |
| **`lite-package.mjs`** | Phase 5 | Exports isolated `tier-1-quick-wins/`, `tier-2-track-d-major/`, `tier-3-track-e-nofix-eol/` bundles (`changes.patch`, `modified-files/`, tier `tests/`, outside `TIER_*.md`, separate `tier-*-build.log`, `{repoSlug}-cve-breakdown.md`/`.csv`), verifies Tier 3 does not descend from Tier 2, and runs verified `tar.xz`/`tar.gz` + `.sha256` archive cleanup. | Emits Markdown + CSV reports and verified compressed archives locally. |

## Quick Copy-Paste Commands

```bash
SCRIPTS=".opencode/skills/foss-remediator/scripts"

# Phase 1: Scan repo, extract ±12-line call-site snippets & detect external parents
node "$SCRIPTS/lite-scan.mjs" --repo . --package org.yaml:snakeyaml --symbols Yaml,load --out .foss-remediator/scan.json

# Phase 1: Triage SCA CSV or IQ JSON (internal-first; record-only external fix when no internal fix exists)
node "$SCRIPTS/lite-triage.mjs" --input iq-report.json --ecosystem java-maven --scan-json .foss-remediator/scan.json --nexus-url "$NEXUS_URL" --out .foss-remediator/triage.json

# Phase 2: Audit LLM-generated tests (GR-010v2) & seal baseline tests (GR-002)
node "$SCRIPTS/lite-gate.mjs" audit-tests --repo . --files src/test/java/PolicyLoaderCveTest.java --forbidden-mock snakeyaml
node "$SCRIPTS/lite-gate.mjs" seal --repo . --files src/test/java/PolicyLoaderCveTest.java

# Phase 3-4: Verify real build (STOP-003), blast radius (GR-005), seal (GR-002) & external-fix provenance
node "$SCRIPTS/lite-gate.mjs" verify-build --repo . --tier 1 --cmd "./mvnw test" --log /workspace/my-app/tier-1-quick-wins/tier-1-build.log
node "$SCRIPTS/lite-gate.mjs" check-blast --repo . --base foss-baseline --cves 1 --triage-json .foss-remediator/triage.json

# Phase 5: Export 3-tier PR bundle & verified archive cleanup
node "$SCRIPTS/lite-package.mjs" export-tier --repo . --tier 1 --base foss-baseline --out-root /workspace/my-app --triage-json .foss-remediator/triage.json --build-log /workspace/my-app/tier-1-quick-wins/tier-1-build.log
node "$SCRIPTS/lite-package.mjs" archive --workspace-dir /workspace/my-app
```
