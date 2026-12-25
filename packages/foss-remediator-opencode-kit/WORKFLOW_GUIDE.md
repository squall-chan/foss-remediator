# Operator & Developer Workflow Guide

This handbook walks developers and security engineers through running **FOSS Remediator for OpenCode** end-to-end using the built-in **zero-dependency Node.js CLI helpers** (`.opencode/skills/foss-remediator/scripts/lite-{scan,triage,runtime,remediate,gate,package,batch,install}.mjs`), native developer CLI tools, and OpenCode's 5-agent roster (zero plugins, zero database, zero external npm packages).

---

## 0. Fast-Path CLI Helper Cheat Sheet

Run these 8 zero-dependency Node.js (`>= 20`) helpers directly (cross-platform Windows / macOS / Linux) before invoking LLM reasoning:

```bash
SCRIPTS=".opencode/skills/foss-remediator/scripts"

# 0. Phase 0: Resolve polyglot build runtime (JDK/Node/Python/.NET/Go/Rust) & SOTA fast build flags
node "$SCRIPTS/lite-runtime.mjs" --repo . --ecosystem node-npm --user-instructions "Use Node 22"

# 1. Phase 1: Triage IQ JSON, CSV, Trivy, OSV-Scanner, CycloneDX, or SARIF (parallel multi-Nexus + >=90d EOL + 72h cooldown)
node "$SCRIPTS/lite-triage.mjs" --input iq-report.json --repo . --ecosystem java-maven --nexus-urls "$NEXUS_URLS" --out .foss-remediator/triage.json

# 2. Phase 0/1/1.5: 1-pass multi-CVE scan (9 ecosystems, N-level Maven parents + ~/.m2, call-site anatomy, failure hints & scan cache)
node "$SCRIPTS/lite-scan.mjs" --repo . --triage-json .foss-remediator/triage.json --out .foss-remediator/scan.json

# 3. Phase 2: Audit LLM tests (GR-010v2), run automated P12 mutant check & seal baseline (GR-002)
node "$SCRIPTS/lite-gate.mjs" audit-tests --repo . --files src/test/java/PolicyLoaderCveTest.java --forbidden-mock snakeyaml
node "$SCRIPTS/lite-gate.mjs" mutate-check --repo . --file src/main/java/PolicyLoader.java --line 44 --cmd "./mvnw test -Dtest=PolicyLoaderCveTest"
node "$SCRIPTS/lite-gate.mjs" seal --repo . --files src/test/java/PolicyLoaderCveTest.java

# 4. Phase 3-4: Apply Tier-1 Quick Wins with 0-token auto-recovery (minor ladder + batch bisect), optional Track D codemod & CI-GATE-01..09
node "$SCRIPTS/lite-remediate.mjs" --repo . --triage-json .foss-remediator/triage.json --auto-recover --ecosystem java-maven --cmd "./mvnw test -T 1C"
node "$SCRIPTS/lite-remediate.mjs" --repo . --codemod snakeyaml --dry-run
node "$SCRIPTS/lite-gate.mjs" verify-all --repo . --tier 1 --base foss-baseline --cmd "./mvnw test" --files src/test/java/PolicyLoaderCveTest.java --triage-json .foss-remediator/triage.json --forbidden-mock snakeyaml

# 5. Phase 5: Emit OpenVEX, export internal + separate external tiers (table-format reports) & run verified archive cleanup (no archive.sha256 sidecar)
node "$SCRIPTS/lite-package.mjs" emit-vex --cve CVE-2024-0001 --package org.example:unused --out /workspace/my-app/tier-1-quick-wins/openvex.json
node "$SCRIPTS/lite-package.mjs" export-tier --repo . --tier 1 --base foss-baseline --out-root /workspace/my-app --triage-json .foss-remediator/triage.json --gate-json .foss-remediator/ci-gate-tier1.json --build-log .foss-remediator/tier-1-build.log
node "$SCRIPTS/lite-package.mjs" export-tier --repo . --tier quick-wins-external --out-root /workspace/my-app --triage-json .foss-remediator/triage.json
node "$SCRIPTS/lite-package.mjs" export-tier --repo . --tier track-D-external --out-root /workspace/my-app --triage-json .foss-remediator/triage.json
node "$SCRIPTS/lite-package.mjs" archive --workspace-dir /workspace/my-app

# 6. Multi-Repo Squad Batch: Parent-POM-first local parallel waves with shared single-flight Nexus cache
node "$SCRIPTS/lite-batch.mjs" --repos ../corp-parent,../svc-a,../svc-b --concurrency 3 --nexus-urls "$NEXUS_URLS" --out-dir /workspace/batch-summary
```

---

## 1. Multi-Agent Coordination Flow

```mermaid
flowchart TB
    USER["Developer / AppSec Engineer<br/>(/foss-run or phase command)"] --> ORCH["foss-orchestrator<br/>(Primary Coordinator)"]
    ORCH -->|"Phase 1: Multi-Level Parent POMs,<br/>IQ REST->CLM Fallback, Multi-Nexus,<br/>5-Layer Reachability, Tracks A-E"| ARCH["foss-remediation-architect<br/>(Read-Only Analyst)"]
    ARCH -->|"SSVC-Ranked Plan +<br/>Record-Only External URLs"| ORCH
    ORCH -->|"Phase 1.5 & 2: ±12-Line Context,<br/>P1-P12 LLM Tests + 6-Tag Comments,<br/>P12 Mutant Kill + SHA-256 Seal"| TEST["foss-test-architect<br/>(Test Author & Sealer)"]
    TEST -->|"Sealed Baseline Tests<br/>(.foss-remediator/baseline-seal.sha256)"| ORCH
    ORCH -->|"Phase 3 & 4: Tier 1 -> Tier 2 (T1+D)<br/>-> Tier 3 (T1 ONLY, no T2),<br/>Real Builds + 9-Check Audit"| REM["foss-remediator<br/>(Surgical Implementer)"]
    REM -.->|"Build Failure Log<br/>(Dynamic OODA Pivot, Max 3x)"| ARCH
    REM -->|"3-Tier PR Packages +<br/>Separate Build Logs + Archive"| ORCH
    ORCH -->|"Phase 6: Independent Audit<br/>(Track D/E or blastScore > 4)"| REV["foss-review-summarizer<br/>(Read-Only Skeptical Auditor)"]
    REV -->|"1-Page EXECUTIVE_REVIEW_BRIEF.md"| HITL["Human PR & CAB Sign-Off (HITL)"]
```

---

## 2. Phase-by-Phase Execution Playbook

### Phase 0 — Pre-Flight & Supply-Chain Hygiene (`/foss-preflight`)

1. **Branch Isolation from `main`:**
   - **macOS / Linux:**
     ```bash
     git status --short
     git fetch origin main && git checkout -b foss-remediate/$(date +%Y%m%d-%H%M%S) origin/main
     ```
   - **Windows PowerShell:**
     ```powershell
     git status --short
     $ts = Get-Date -Format "yyyyMMdd-HHmmss"
     git fetch origin main; git checkout -b "foss-remediate/$ts" origin/main
     ```
2. **Ecosystem & Toolchain Check:** Verify native binaries for the detected stack (`java`/`./mvnw`, `./gradlew`, `node`/`npm`/`pnpm`, `python`/`pytest`, `go`, `dotnet`, `cargo`, `bundle`, `composer`).
3. **Read `Agent.md` Safely (`GR-004`):** Extract internal Sonatype IQ URL, internal Nexus/Artifactory URLs, Confluence architecture links, and repo build notes. **NEVER** open or echo `.env`, `*.p12`, `*.jks`, `*.pem`, `*.key`, or `~/.m2/settings.xml` passwords.
4. **Supply-Chain Baseline:**
   - Use `npm install --ignore-scripts` for all npm lockfile updates.
   - Enforce a **72-hour release-age cooldown** on newly published package versions (bypassed automatically ONLY for active **CISA KEV** vulnerabilities).
   - Check whether the repository already has runnable automated tests (if `0` tests exist, Phase 1.5 MUST author runnable bootstrap + call-site tests first so `testsExecuted >= 1` under `STOP-003`).

---

### Phase 1 — Multi-Level Discovery, IQ Fallback, Multi-Nexus & Record-Only External Fixes (`/foss-triage`)

#### A. Sonatype IQ REST-First → Mandatory Live Build Fallback & Record-Only External Fix Decision Flow

```mermaid
flowchart TD
    START["Start CVE Discovery<br/>(Agent.md IQ URL + Env Creds)"] --> REST["Query Sonatype IQ REST API v2<br/>(/applications, /reports, /raw, /policy,<br/>Component Remediation API)"]
    REST -->|"Fresh report returned"| EXTRACT["Extract ALL IQ Signals<br/>(next-non-failing, next-no-violations,<br/>suggestedVersionChanges, fixed ranges)<br/>+ Backfill Maven 'managed' versions"]
    REST -->|"HTTP 401/403/404/5xx, timeout,<br/>missing or stale report"| CLM["Mandatory Live Build Fallback:<br/>./mvnw com.sonatype.clm:clm-maven-plugin:evaluate<br/>(or nexus-iq-cli for non-Maven)"]
    CLM -->|"Report generated"| EXTRACT
    CLM -->|"IQ unavailable / offline"| PUBLIC["User SCA CSV/JSON or Native Audit +<br/>OSV.dev / NVD / CISA KEV / FIRST EPSS"]
    PUBLIC --> NEXUS
    EXTRACT --> NEXUS["Reconcile Internal Nexus / Artifactory<br/>(REST + maven-metadata.xml fallback;<br/>exclude quarantined; check >= 3m EOL & 72h cooldown)"]
    NEXUS -->|"Internal EOL-safe fix EXISTS"| APPLY["Route to Track C (Tier 1 Minor/Patch)<br/>or Track D (Tier 2 Major)<br/>(Skip external lookup)"]
    NEXUS -->|"NO internal fix exists"| FLOOR{"Confirmed upstream<br/>fix floor exists?"}
    FLOOR -->|"Yes"| EXT["Best-effort lookup on OSV/NVD/Maven Central/<br/>npmjs/PyPI/pkg.go.dev/NuGet/crates.io<br/>RECORD ONLY: External Fix Version + Clickable URL<br/>(NEVER apply to manifests/code!) -> Track E (Tier 3)"]
    FLOOR -->|"No (Unpatched / Zero-Fix EOL)"| NOFIX["Track E (Tier 3) Remove/Replace Proposal<br/>(NEVER fabricate external fix version!)"]
```

**Why this prevents missed Tier 1 Quick Wins & false "no-fix internal" reports:**
- Always capture & record the **full Sonatype IQ security advisory** (`source`, `advisoryUrl`, `summary`, `explanation`, `recommendation`, `vulnerableVersionRange`) and extract canonical **`iqMinFixVersion`** from **all** IQ remediation signals (`next-non-failing`, `next-no-violations`, `next-no-security-violations`, `next-*-with-dependencies`, `suggestedVersionChanges`, per-issue `minFixVersion`/`fixedVersions`/`vulnerableVersionRange`, advisory recommendation prose, and policy violation text).
- Always backfill Maven `installedVersion: managed` from `./mvnw help:effective-pom` **before** checking whether a fix is same-major (Tier 1) vs. major (Tier 2).
- Query ALL configured internal Nexus/Artifactory registries **FIRST** and compare the **latest non-quarantined EOL-safe internal version** against the advisory minimum requirement (`iqMinFixVersion`): **ONLY look for external fixes from reliable sources when the latest versions from internal CANNOT meet the minimum requirement from the advisory report** (or the advisory provides no minimum fix). Never falsely report "no-fix internal" when an internal IQ minimum fix is not quarantined or confirmed absent everywhere internally.
- Deduplicate findings by `(cveId, packageKey)` so shared CVEs spanning multiple artifacts never overwrite each other.

#### B. Multi-Level Maven `<parent>` POM & Multi-Module Reactor Decision Matrix

For Java/Maven repos with multi-level `<parent>` hierarchies (e.g., `leaf-module -> sub-parent -> root -> squad-parent -> lob-parent -> global-corp-parent -> spring-boot-starter-parent -> spring-boot-dependencies`):

```bash
./mvnw dependency:tree -DoutputType=text > .foss-remediator/dep-tree.txt
./mvnw help:effective-pom -Doutput=.foss-remediator/effective-pom.xml
```

| Ancestor / Ownership Scenario | Permitted Safe Action | Forbidden Actions |
| :--- | :--- | :--- |
| **Newer direct parent in internal Nexus (same-major, EOL-safe)** | **Pass 1:** Upgrade `<parent>` version first, strip redundant stale child overrides across root + descendant `<modules>` (preserving `${revision}`), close subsumed child CVEs as `SUBSUMED_BY_PARENT_UPGRADE`. | Leaving conflicting hardcoded `<version>` tags in child submodules. |
| **OSS parent (`spring-boot-starter-parent`) binds `${prop}` cleanly with 0 closer literal pins & 0 unresolved ancestors** | Override `<properties>` cleanly (or upgrade `<parent>` in Pass 1). | Assuming child `<properties>` override an imported BOM (`<scope>import</scope>`). |
| **Intermediate corporate parent is opaque/unresolved, pins a literal version, or imports a BOM (`<scope>import</scope>`)** | **Fail closed to Rank-1 child `<dependencyManagement>`** using an **atomic cohesive family BOM/pin** (`jackson-bom`, `netty-bom`, `spring-framework-bom`, `logback`, `slf4j`, `hibernate`, `tomcat`, `jetty-bom`, `junit-bom`, `grpc-bom`, `aws-sdk-bom`, `okhttp-bom`) + emit a Corporate Parent Escalation XML patch for the owning corporate parent layer. | Silently relying on `<properties>`, detaching the corporate/grandparent POM, or pinning a `GRANDPARENT_POM` as a JAR in `<dependencyManagement>`. |
| **Legacy Spring Boot `2.x` / JDK `< 17` (even when inherited from Level 2–5 grandparent)** | Apply only binary-compatible same-generation fixes; route Spring `6+` / Tomcat `10+` / Logback `1.4+` / Hibernate `6+` / Jakarta EE `9+` upgrades to **Track D** or **Track E** escalation. | Injecting JDK 17+ / Jakarta EE 9+ JARs into a JDK 8/11 Spring Boot 2.x service. |

#### C. 5-Layer Fail-Closed Reachability Checklist
Only assign Track A (`OPENVEX_NOT_AFFECTED`) or Track B (`DEAD_DEPENDENCY_REMOVAL`) when **all 5 layers clear**:
1. **Runtime Assets:** `rg -n "<pkg|class|artifact>" src/main/resources/ config/ *.xml *.yml *.yaml *.properties META-INF/services/ templates/`
2. **Direct & Cross-File Call Graph:** `rg -n -C 12 "<import|symbol>" src/ app/ lib/` (trace helper wrappers to endpoints).
3. **Dynamic / Reflection / Auto-Config Guard:** Check `Class.forName`, `ObjectInputStream`, `importlib`, `eval`, Spring Boot/Jackson/Tomcat/Flask auto-configuration, and unresolved transitive trees.
4. **Native Call-Stack Tools (If Installed):** `jdeps` (Java) or `govulncheck ./...` (Go).
5. **Runtime Telemetry Gate:** Active CISA KEV or deserialization CVEs require empirical runtime zero-load proof before Track A OpenVEX is allowed; otherwise fail closed to Track C/D/E.

---

### Phase 1.5 & Phase 2 — Context-Backed LLM Tests, 6-Tag Comments & Baseline Seal (`/foss-gen-tests`)

1. **Zero Static Templates (`GR-010v2`):** Never emit copy-pasted boilerplate or tautological assertions (`assertTrue(true)`, `expect(true).toBe(true)`).
2. **Mandatory 6-Tag Developer Rationale Comment Example (Java / JUnit 5):**
   ```java
   /**
    * CVE: CVE-2022-1471 (org.yaml:snakeyaml 1.33 -> 2.2)
    * Call-Site: src/main/java/com/app/config/PolicyLoader.java:44 -> PolicyLoader.loadRules -> new Yaml().load(input)
    * Return-Contract: Casts returned Map<String, Object>, reads "threshold" as BigDecimal, throws ConfigException on null/empty
    * Failure-Mode: SnakeYAML 2.x removes no-arg Yaml() unsafe constructor & requires LoaderOptions + SafeConstructor
    * Principles: P1, P2, P3, P4, P5, P6, P7, P10, P12
    * Rationale: If this test fails after upgrading SnakeYAML, policy YAML deserialization breaks numeric threshold parsing or silently accepts untrusted YAML tags in production.
    */
   ```
3. **Zero-Test Repo Bootstrap (`STOP-003`):** If the repo currently executes `0` tests, author genuine runnable bootstrap + call-site tests first so `testsExecuted >= 1`.
4. **Automated `P12` Call-Site Mutant Verification:**
   ```bash
   node .opencode/skills/foss-remediator/scripts/lite-gate.mjs mutate-check --repo . --file <sourceRel> --line <callSiteLine> --cmd "<targeted test cmd>"
   ```
   *(Injects `<= 2` targeted semantic mutants inside a byte-exact `try/finally` rollback sandbox, confirms the characterization test kills the mutant, and restores exact original bytes automatically.)*
5. **Cross-Platform SHA-256 Baseline Seal & `GR-010v2` Audit (`GR-001`, `GR-002`, `GR-010v2`):**
   ```bash
   node .opencode/skills/foss-remediator/scripts/lite-gate.mjs audit-tests --repo . --files <generated-test-files-csv> --forbidden-mock <targetLib>
   node .opencode/skills/foss-remediator/scripts/lite-gate.mjs seal --repo . --files <sealed-test-files-csv>
   ```
   *(Works identically on Linux, macOS, and Windows — no `sha256sum` vs. `Get-FileHash` divergence!)*

---

### Phase 3 & Phase 4 — 3-Tier Git Isolation, Dynamic OODA Builds & 9-Check Audit (`/foss-remediate`, `/foss-verify`)

#### A. Exact 3-Tier Branch Isolation Model

```mermaid
gitGraph
   commit id: "origin/main"
   branch foss-baseline
   commit id: "Sealed P1-P12 Tests + baseline-seal.sha256"
   branch foss-tier1
   commit id: "Tier 1: Quick Wins (Tracks A/B/C + Parent Pass 1)"
   branch foss-tier2
   commit id: "Tier 2: Cumulative (Tier 1 + Track D Major + Retired-Method Fixes)"
   checkout foss-tier1
   branch foss-tier3
   commit id: "Tier 3: Tier 1 ONLY (NO Tier 2!) + Track E Proposals/Seam Tests"
```

- **Tier 2** MUST branch from **`foss-tier1`** (contains ALL Tier 1 fixes + Track D major upgrades).
- **Tier 3** MUST ALSO branch from **`foss-tier1`** — **NEVER** from `foss-tier2` (contains ALL Tier 1 fixes + Track E No-Fix/EOL analysis, strictly **excluding** Tier 2).

#### B. SOTA Build-Speed Optimization (Principle #15) & Dynamic OODA Pivot Playbook (Max 3 Attempts)
- **Fast Inner OODA -> Full Certification Gate (100% `GR-003` / `STOP-003` Safe):** Avoid blind `clean` during inner repair passes, run post-warmup verification offline (`-o`, `--offline`, `--prefer-offline`, `--no-restore --no-build`, `uv sync --offline`), target only the affected module/test slice while iterating (`-pl :mod -am`, `pytest --lf -x`, `go test ./pkg/...`, `cargo nextest run -p crate`, `dotnet test --filter`), and leverage native accelerators (`mvnd` + `MAVEN_OPTS="-XX:+TieredCompilation -XX:TieredStopAtLevel=1"` + `-T 1C` + `rwlock-local` + Surefire `reuseForks=true`; Gradle 8/9 `--configuration-cache --build-cache --parallel --watch-fs`; `pnpm --frozen-lockfile --prefer-offline --ignore-scripts` + `NODE_COMPILE_CACHE` + `tsgo`; `uv` + `pytest-xdist -n auto --dist=worksteal`; Go `GOCACHE`/1.25 `GOMAXPROCS`; Rust `sccache` + `CARGO_INCREMENTAL=0` + `mold` + `cargo-nextest`; .NET 9/10 decoupled `restore -> build --no-restore -> test --no-build --no-restore` + MTP; Ruby `Bootsnap` + `RUBY_YJIT_ENABLE=1`; PHP `ParaTest` + OPcache CLI; Windows 11 Dev Drive ReFS / Linux OverlayFS). **Always run the full test suite (`testsExecuted >= 1`) before marking any tier `prReady`.**
- **Slow enterprise build still compiling?** Issue `PIVOT_EXTEND_BUILD_TIMEOUT` (`15–30m+`) — never abort a healthy streaming build prematurely.
- **Nexus `403` quarantine or `401` auth error?** Fail fast immediately (do not burn retries), log the quarantined coordinate, and escalate to Track E / internal Nexus unblock.
- **One CVE breaks a multi-CVE batch?** Issue `PIVOT_SPLIT_BATCH` so clean Tier 1 Quick Wins still ship verified.
- **Retired method or changed constructor signature in Track D?** Issue `PIVOT_CODEMOD_OR_ADAPTER` within `<= 5` non-test files & `<= 150` net lines (`GR-005`).
- **Still failing after 3 bounded attempts?** Roll back cleanly to the checkpoint (`git checkout -- ...`), preserve clean Tier 1 fixes, and escalate to Track E.

#### C. Mandatory 9-Check Pre-Merge Audit (`CI-GATE-01`..`CI-GATE-09`)
Verify all 9 checks manually before marking any tier `prReady`:
1. `CI-GATE-01`: `sha256sum -c .foss-remediator/baseline-seal.sha256` passes (`0` modified/deleted sealed tests).
2. `CI-GATE-02`: Real native build exited `0`, `testsExecuted >= 1`, zero skip flags, full log saved (`tier-{1,2,3}-build.log`).
3. `CI-GATE-03`: Dual-mode exploit/removal tests pass with `FOSS_VERIFY_EXPLOITS=true` / `FOSS_VERIFY_REMOVED=true`.
4. `CI-GATE-04`: Generated tests contain `0` static templates, `0` tautologies, `0` target-library mocks, and `6/6` comment tags.
5. `CI-GATE-05`: Call-site-scoped confidence `>= 80%` with 1:1 `CRITICAL` major-upgrade failure-mode guards.
6. `CI-GATE-06`: `P12` call-site mutant killed and cleanly reverted.
7. `CI-GATE-07`: Golden Master before/after differential parity verified (`0` numeric/schema/status regressions).
8. `CI-GATE-08`: Post-fix dependency rescan clean (including **live `clm-maven-plugin:evaluate` / `nexus-iq-cli`** when IQ is configured) + native coverage captured if present.
9. `CI-GATE-09`: `git diff --stat` within `<= 5` non-test files & `<= 150` net lines per CVE (`GR-005`), zero external-only fixes applied, zero detached corporate/grandparent POMs, strict Tier 3 exclusion of Tier 2.

---

### Phase 5 & Phase 6 — `/workspace/{repoSlug}` Reports, Table-Format PR Descriptions, Verified Archive & Adversarial Brief (`/foss-review-brief`)

> **Mandatory Table-Format Reporting Standard (Principle #13):** Every Markdown report and `PR_DESCRIPTION.md` inside `/workspace/{repoSlug}` (`REPO_TIERED_REMEDIATION_GUIDE.md`, `TIER_1_QUICK_WINS_REPORT.md`, `TIER_2_TRACK_D_MAJOR_REPORT.md`, `TIER_3_TRACK_E_NOFIX_EOL_REPORT.md`, `QUICK_WINS_EXTERNAL_REPORT.md`, `TRACK_D_EXTERNAL_REPORT.md`, and every per-tier `PR_DESCRIPTION.md`) **MUST ALWAYS use GFM Markdown tables** to present structured explanations of every dependency/code change, affected file/call-site, rationale, and verification gate.

#### Required Tier 1 Quick Wins Table Schema (`TIER_1_QUICK_WINS_REPORT.md` & `PR_DESCRIPTION.md`)
| Fully Qualified Package Name | Type | Upgrade | Change | CVE IDs |
| :--- | :--- | :--- | :--- | :--- |
| `org.apache.commons:commons-compress` | `maven` | `minor` | `1.24.0 -> 1.26.2` | `CVE-2024-25710, CVE-2024-26308` |
| `commons-collections:commons-collections` | `maven` | `dead-removal` | `3.2.1 -> REMOVED` | `CVE-2015-6420` |

#### Required Tier 3 Record-Only External Fix Table Schema (`TIER_3_TRACK_E_NOFIX_EOL_REPORT.md`)
| CVE ID | Package | Installed | Status | External Fix Version (Record-Only — NOT Applied) | External Fix URL (Record-Only) | Next Step |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `CVE-2025-XXXXX` | `com.vendor:lib` | `1.4.2` | `PROPOSAL_READY (GR-008)` | `1.4.5` | `https://central.sonatype.com/artifact/com.vendor/lib/1.4.5` | Request internal Nexus mirror/unblock; do NOT apply directly |

#### Verified Extreme Archive Compression & Cleanup (No `archive.sha256` Sidecar)
```bash
node .opencode/skills/foss-remediator/scripts/lite-package.mjs archive --workspace-dir "/workspace/${repoSlug}"
```
*(Automatically tries `tar -cJf` xz first, falls back to `tar -czf` gzip or pure-Node POSIX USTAR `.tar.gz`, verifies readability in memory without writing any `archive.sha256` sidecar file, and only AFTER verification removes the uncompressed directory.)*

---

## 3. Local Multi-Repo Wave Batching & Troubleshooting

- **Multiple Repositories:** Run `node .opencode/skills/foss-remediator/scripts/lite-batch.mjs --repos <dir1,dir2,...> --concurrency 3` to automatically order local shared Parent POM / BOM repos into Wave 0 and downstream consumers into Wave 1+ while sharing a single-flight Nexus/EOL cache. Summarizes observed factual counts only — **never guesses RAG colors or Value Stream names**.
- **Air-Gapped Environments:** When external URLs (`api.osv.dev`, `endoflife.date`) are unreachable, rely strictly on internal Sonatype IQ (REST → `clm-maven-plugin:evaluate` fallback), internal Nexus/Artifactory (`maven-metadata.xml`), and user-supplied SCA reports; record `externalLookupSkipped: offline`.
- **Windows Line Endings / Hashing:** Use PowerShell `Get-FileHash -Algorithm SHA256` whenever `sha256sum` is unavailable, and check `git diff --ignore-cr-at-eol --stat` so CRLF noise never inflates `GR-005` line counts.
