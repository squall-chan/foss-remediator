# Standalone Manual Workflow (Zero Harness Required)

Use this guide whenever `cyber-core-harness` (`cli.mjs`) is **not** installed. Every phase of the FOSS remediation methodology runs end-to-end with standard developer CLI tools (`git`, `rg`/`grep`, ecosystem build tools, `curl`, `sha256sum`, `tar`).

> **Architecture-Parity vs. Efficiency Trade-off:** Standalone mode delivers the **exact same 15 Architecture Principles**, minimal-impact blast containment, multi-level Maven parent safety, `P1`–`P12` LLM test quality, record-only external fix discipline, SOTA polyglot build-speed flags, and 3-tier PR isolation — while naturally running **sequentially** (one repo/pass at a time), consuming **higher LLM token volume** (no pre-indexed code-graph cache or distilled codemod flywheel), and relying on **strict agent discipline + `opencode.json` shell denies** instead of out-of-band plugin hooks.

---

## Computation-First / Token-Economy Discipline (Emulating Inferential vs. Computational Separation)

Even without an automation engine, **NEVER waste LLM context bulk-reading entire repositories or manually tracing dependency trees**:

| Work Category | Run Deterministically via Native CLI Tools (`0` Extra LLM Context) | Reserve LLM Reasoning For (High-ROI Judgment) |
| :--- | :--- | :--- |
| **Discovery & Inventory** | `./mvnw dependency:tree`, `./mvnw help:effective-pom`, `npm ls --all`, `pip list`, `go list -m all`, `dotnet list package --include-transitive`, `cargo tree`, `curl` IQ/OSV/NVD/EOL | Resolving ambiguous corporate parent escalation strategy and complex multi-CVE interactions |
| **Reachability & Context** | `rg -n -C 12 "<symbol>" src/ config/`, `jdeps`, `govulncheck`, runtime config greps (`*.xml`, `*.yml`, `META-INF/services/*`) | Evaluating Layer 3.5 ambiguous dynamic/reflection call paths (always fail closed) |
| **Test Synthesis** | `sha256sum` / `Get-FileHash` sealing, running native test suites, checking `git diff --stat` | Synthesizing 100% repo-specific `P1`–`P12` tests with **6-tag developer comments** grounded in exact `±12`-line snippets & return contracts (`GR-010v2`) |
| **Remediation & Recovery** | Real builds (`./mvnw test`, `npm test`, `pytest`, etc.), `npm install --ignore-scripts`, `git checkout` rollbacks | Track D major-upgrade retired-method code adaptations, Track E micro-seam blueprints, and dynamic OODA build-failure pivots |
| **Delivery & Review** | `git diff`, `tar -cJf`, `sha256sum` archive checks, CSV/Markdown table emission | Independent skeptical 3-lens adversarial audit (`@foss-review-summarizer`) |

---

## Phase 0 — Pre-Flight, Supply-Chain Hygiene & Safe Branch Isolation

1. **Verify clean working tree & branch from `main`** (never commit directly to `main` or `master`):
   ```bash
   git status --short
   git fetch origin main && git checkout -b foss-remediate/$(date +%Y%m%d-%H%M%S) origin/main
   ```
   *(If a legacy repository uses `master` instead of `main`, branch from `origin/master`. On Windows PowerShell, use `Get-Date -Format "yyyyMMdd-HHmmss"`.)*
2. **Detect ecosystem & verify native build tools exist** (covers all 9 standard ecosystems + custom stacks):
   - **Java (Maven / Gradle):** `java -version`, `./mvnw -v` (or `mvn -v`), `./gradlew -v`
   - **Node / TS:** `node -v`, `npm -v` / `pnpm -v` / `yarn -v`
   - **Python:** `python --version`, `pytest --version`, `pip --version`
   - **Go / .NET / Rust:** `go version`, `dotnet --version`, `cargo --version`
   - **Ruby / PHP:** `bundle -v`, `composer -V`
3. **Read repository guidance (`Agent.md` / `AGENTS.md`):** Extract internal Sonatype IQ Server URL, internal Nexus/Artifactory registry URLs, Confluence architecture notes, and repo-specific Maven/Gradle/test commands.
   - **Hard Secret Guard (`GR-004`):** NEVER read, echo, or commit `.env`, `*.p12`, `*.jks`, `*.pem`, `*.key`, `~/.m2/settings.xml` passwords, or plaintext tokens. Credentials must live solely in environment variables or Vault.
4. **Supply-Chain Defense Defaults:**
   - **npm/pnpm:** Always run `npm install --ignore-scripts` (never execute untrusted install lifecycle scripts) and verify exit code `0`.
   - **72-Hour Release-Age Cooldown:** Avoid adopting brand-new package versions published `< 72` hours ago (check registry publish timestamp) **unless** the CVE is an active **CISA KEV** (actively exploited emergency bypass).

---

## Phase 1 — Polyglot Discovery, Multi-Level Maven Parents, IQ Fallback, Reachability & 5-Track Triage

### 1.1 Inspect Full Dependency Graph & Multi-Level Maven `<parent>` POM Chains

- **Java / Maven (Multi-Level `<parent>` + Multi-Module Reactor Playbook):**
  ```bash
  ./mvnw dependency:tree -DoutputType=text > .foss-remediator/dep-tree.txt
  ./mvnw help:effective-pom -Doutput=.foss-remediator/effective-pom.xml
  ```
  Follow Maven's exact **2-phase closest-first inheritance rules** (up to 12 ancestor levels, e.g., `leaf-module -> sub-parent -> root -> squad-parent -> lob-parent -> global-corp-parent -> spring-boot-starter-parent -> spring-boot-dependencies`):
  1. **Check parent ownership & `<relativePath>` first:** Separate `IN_REPO` reactor parents (preserving CI-friendly `${revision}`), external `CORPORATE` parents (`com.<org>.*`), and external `OSS` parents (`spring-boot-starter-parent`). **NEVER detach corporate or grandparent POMs**, and **NEVER pin a `GRANDPARENT_POM` as a fake JAR inside `<dependencyManagement>`**.
  2. **Inspect `<activeByDefault>true</activeByDefault>` profiles & nested `<modules>`:** Inventory and search every leaf module recursively (`root -> sub-parent -> leaf`), and check whether any submodule hardcodes an explicit `<version>` or `<dependencyManagement>` override that shadows the root POM.
  3. **Respect closest-first override precedence (Fail-Closed):**
     - **Pass 1 (Preferred):** Upgrade `<parent>` / imported BOM first (e.g., newer direct corporate parent or same-major OSS parent in Nexus) and strip redundant stale child overrides across root + descendant `<modules>` so fixed child CVEs close as `SUBSUMED_BY_PARENT_UPGRADE`.
     - **Property override (`<properties>`) is SAFE ONLY when** the winning ancestor binds `${prop}` directly (e.g., `spring-boot-starter-parent` property) with **zero closer literal `<dependencyManagement>` pins** and **zero unresolved intermediate parents**.
     - **Fail Closed to Rank-1 child `<dependencyManagement>`** whenever any intermediate parent is opaque/unresolved, manages the dependency via `<scope>import</scope>` BOM (child properties do **not** penetrate imported BOMs!), or pins a literal version. Override cohesive families **atomically** (e.g., import `jackson-bom`, `netty-bom`, `spring-framework-bom`, `jetty-bom`, `logback`, `slf4j`, `hibernate`, `tomcat`, `junit-bom`, `grpc-bom`, `aws-sdk-bom`, `okhttp-bom` at Rank-1 of `<dependencyManagement>`) to prevent `NoSuchMethodError` version skew.
     - **Compatibility-Boundary Guard:** Block binary-incompatible tactical pins on legacy stacks (e.g., Spring `6+`, Tomcat `10+`, Logback `1.4+`, Hibernate `6+`, Jakarta EE `9+` on **Spring Boot `2.x` / JDK `< 17`** — even when JDK/Boot versions are inherited from a Level 2–5 grandparent!).
     - **Corporate Parent Escalation:** If a vulnerability is owned by an external corporate parent/grandparent with no newer Nexus release, document an exact XML patch proposal targeting the owning corporate parent layer alongside any safe temporary child Rank-1 override.
- **Other Ecosystems:**
  - **Gradle:** `./gradlew dependencies`
  - **Node:** `npm ls --all` (or `pnpm list --depth Infinity`) + `npm audit --json`
  - **Python:** `pip list --format=json` (or `pipdeptree`) + `pip-audit`
  - **Go / .NET / Rust / Ruby / PHP:** `go list -m all` (`govulncheck ./...`), `dotnet list package --include-transitive --vulnerable`, `cargo tree`, `bundle list`, `composer show`

### 1.2 Discover CVEs: Internal Sonatype IQ REST First -> Mandatory `clm-maven-plugin:evaluate` Fallback -> Public Failover

1. **Step A — Internal Sonatype IQ REST API v2 First (Zero JVM, Fast):**
   If `Agent.md` provides an internal Sonatype IQ Server URL (and credentials exist in environment variables, e.g., `$SONATYPE_IQ_USER` / `$SONATYPE_IQ_TOKEN`):
   - Query `/api/v2/applications?publicId=<appId>`, `/api/v2/reports/applications/<internalId>`, the latest `/raw` and `/policy` reports, and Component Remediation API v2 (`/api/v2/components/remediation/application/<internalId>`).
   - Record the **Sonatype IQ Report URL** for every report and CVE breakdown.
2. **Step B — Mandatory Live Build Fallback Whenever REST Fails or Lacks a Fresh Report:**
   Whenever obtaining the Sonatype IQ report via REST fails (HTTP `401`/`403`/`404`/`5xx`, timeout, missing prior scan, stale report, or commit drift), **automatically fall back to running a live build evaluation**:
   - **Java / Maven:**
     ```bash
     ./mvnw com.sonatype.clm:clm-maven-plugin:evaluate \
       -Dclm.serverUrl="$SONATYPE_IQ_URL" \
       -Dclm.applicationId="<applicationId>" \
       -Dclm.stage=build
     ```
     Harvest the generated `iq-eval-result.json` / `target/sonatype-clm/*.json` and the printed IQ report URL from Maven stdout.
   - **Non-Maven Ecosystems:** Run `nexus-iq-cli -s "$SONATYPE_IQ_URL" -i "<applicationId>" -t build -r .foss-remediator/iq-eval-result.json .`
3. **Step C — Full Sonatype IQ Advisory Capture & Minimum Fix Extraction:**
   - Capture and record the **full Sonatype IQ security advisory** (`source`, `advisoryUrl`, `summary`/`description`, `explanation`, `recommendation`, `vulnerableVersionRange`) and extract canonical **`iqMinFixVersion`** from **ALL** IQ signals (`next-non-failing`, `next-no-violations`, `next-no-security-violations`, `next-*-with-dependencies`, `suggestedVersionChanges`, `packageUrl`-only version changes, per-issue `minFixVersion`/`fixedVersions`/`vulnerableVersionRange`/`condition`, advisory recommendation prose, and policy violation text).
   - Backfill any `installedVersion: managed` Maven component from `.foss-remediator/effective-pom.xml` **before** track classification so same-major minor/patch fixes are **never** misrouted out of Tier 1!
   - **NEVER falsely report "no-fix internal"** when Sonatype IQ already reported an EOL-safe internal minimum fix version that is NOT quarantined and NOT confirmed absent across ALL configured internal Nexus servers.
   - Deduplicate by `(cveId, packageKey)` (never by `cveId` alone, because one CVE can affect multiple sibling artifacts).
   - Query internal Nexus/Artifactory **FIRST** and consult external reliable sources (OSV.dev `https://api.osv.dev/v1/query`, NVD, CISA KEV, FIRST EPSS) **ONLY** when the latest non-quarantined EOL-safe versions from internal CANNOT meet the minimum requirement from the advisory report (or IQ is unavailable / gave no minimum fix).

### 1.3 Multi-Nexus Golden Source + Internal-Latest-vs-Advisory-Min Gate + Record-Only External Fix

1. **Internal Nexus / Artifactory Is the Golden Source** (Confluence / wikis are SOP & architecture guidance only — never treat wiki version tables as authoritative):
   - Check ALL configured internal Nexus/Artifactory registries (`Agent.md` URLs, `pom.xml` `<repositories>`, `~/.m2/settings.xml`, `.npmrc`, `pip.conf`) **FIRST**, falling back from empty or pagination-truncated REST searches to `maven-metadata.xml` (matching Maven qualifiers like `.Final` / `.RELEASE`) and excluding any version quarantined by Nexus Firewall (`403` / policy block).
   - Compare the **latest non-quarantined EOL-safe internal version** against the advisory minimum requirement (`iqMinFixVersion`). Never let an empty unindexed REST search or partially unreachable Nexus server wipe a verified Sonatype IQ minimum fix; verify exact coordinates directly across all internal Nexus servers first and preserve the IQ minimum fix unless confirmed `404` absent or `403` quarantined everywhere internally.
2. **Strict Record-Only External Fix Rule (ONLY When Latest Internal Versions Cannot Meet the Advisory Minimum Requirement):**
   - **Skip all external lookups** whenever the latest non-quarantined EOL-safe versions from internal Nexus/Artifactory ALREADY meet the minimum requirement from the Sonatype IQ advisory report (`internalLatestVersion >= iqMinFixVersion`)!
   - **ONLY when the latest versions from internal CANNOT meet the minimum requirement from the advisory report** (`internalLatestVersion < iqMinFixVersion`, internal latest is imminent-EOL / `403` quarantined / `404` absent across ALL configured internal Nexus servers, or IQ provided no minimum fix) **AND** a confirmed upstream fix version floor exists (never fabricate an external fix for an unpatched or zero-fix EOL CVE!):
     - Best-effort look up the fixed version on reliable public upstream sources (**OSV.dev**, **NVD**, **GitHub Advisories**, **Maven Central** `central.sonatype.com`, **npmjs.com**, **pypi.org**, **pkg.go.dev**, **nuget.org**, **crates.io**, **rubygems.org**, **packagist.org**) and double-check that exact version across every configured internal Nexus server (promoting it back to internal if found!).
     - **RECORD ONLY** both `External Fix Version (Record-Only)` and clickable `External Fix URL (Record-Only)` in `TIER_3_TRACK_E_NOFIX_EOL_REPORT.md` and `{repoSlug}-cve-breakdown.md`/`.csv`.
     - **NEVER apply an external-only fix version to target repository manifests or source code!** Route the CVE to Track E / Tier 3 so platform/security teams can mirror/unblock it in internal Nexus first.
3. **Imminent-EOL Rejection (`GR-009`) & CISA SSVC Prioritization:**
   - Query `https://endoflife.date/api/<product>.json` (or vendor release schedule). Reject any candidate version with `< 90` days (`3` months) remaining OSS EOL.
   - Prioritize remediation order using **CISA SSVC** (`Act` [active KEV + reachable] > `Attend` [high EPSS/critical] > `Track*` > `Track`).

### 1.4 Five-Layer Fail-Closed Reachability Verification (Never Bulk-Read the Whole Repo)

Only classify a CVE as Track A (`OPENVEX_NOT_AFFECTED`) or Track B (`DEAD_DEPENDENCY_REMOVAL`) if **ALL 5 layers clear**; any ambiguity fails closed to `POTENTIALLY_REACHABLE`:

1. **Layer 1 — Non-Code Runtime Assets:** `rg -n "<package|class|bean|artifact>" src/main/resources/ config/ *.xml *.yml *.yaml *.properties META-INF/services/ templates/ vite.config.* webpack.config.*`
2. **Layer 2 — Direct & Cross-File Call Graph:** `rg -n -C 12 "<import-or-symbol>" src/ app/ lib/` and trace helper wrappers/re-exports back to entry points/controllers.
3. **Layer 3 — Dynamic Loader, Reflection & Auto-Config Guard:** Check for `Class.forName`, `ObjectInputStream`, `importlib`, `eval`/`require(var)`, Spring Boot / Jackson / Tomcat / Flask auto-configuration, and unresolved static-only dependency graphs (never remove a dependency blindly when the transitive tree is unresolved).
4. **Layer 4 — Native Bytecode / Call-Stack Tooling (If Installed):** Run `jdeps` (Java) or `govulncheck ./...` (Go) when available; `REACHABLE` always overrides static `UNREACHABLE`.
5. **Layer 5 — Runtime Telemetry Gate:** Active CISA KEV or deserialization CVEs require empirical runtime zero-load evidence (e.g., JVM `-Xlog:class+load` / eBPF / `sys.modules` trace) before Track A OpenVEX is permitted; without it, fail closed to Track C/D/E.

### 1.5 Assign One Track per CVE

Route every CVE per [remediation-tracks-and-eol.md](remediation-tracks-and-eol.md):
- **Track A (`OPENVEX_NOT_AFFECTED`):** Used package, all 5 reachability layers prove `0` reachable paths -> emit OpenVEX v0.2.0 JSON (`0` code edits).
- **Track B (`DEAD_DEPENDENCY_REMOVAL`):** `0` code/config refs AND `0` transitive dependents (and NOT a `<parent>` or `<scope>import</scope>` BOM) -> **Tier 1 Quick Win**.
- **Track C (`MINOR_OR_PATCH_UPGRADE`):** Internal EOL-safe (`>= 90` days) same-major fix exists -> **Tier 1 Quick Win**.
- **Track D (`MAJOR_UPGRADE_DEEP_DIVE`):** Requires internal EOL-safe major jump (or current line `< 90` days EOL) -> **Tier 2** (mandatory Phase 1.5 impact deep-dive + LLM tests before editing, `GR-007`).
- **Track E (`NO_FIX_REMEDIATION_PLAN`):** No internal EOL-safe fix (including external-fix record-only cases or true no-fix/EOL) -> **Tier 3** proposal only; **STOP before editing production code** unless explicitly human-approved (`GR-008`).

---

## Phase 1.5 & Phase 2 — Context-Backed LLM Test Synthesis, Mutation Check & Baseline Lock

1. **Extract Exact Repo Call-Site Context (NEVER Use Static Templates — `GR-010v2` / `P3`):**
   For every Track D/E CVE (and any risky Track C CVE), inspect `±12` lines around every call site (`rg -n -C 12`), capturing:
   - Exact `file:line`, enclosing class/function, invoked library method, and passed arguments/option keys,
   - **Downstream return-value usage & caller contracts** (fields read, casts, null checks, HTTP/status mapping),
   - Surrounding `if`/guard branches and `try/catch` exception contracts,
   - Library-specific major-upgrade failure modes & **retired/signature-changed methods** (breaking APIs, removed constructors, silent default shifts, numeric/precision drift),
   - Repo architecture invariants from `Agent.md` / Confluence docs (if provided), and
   - **One existing test file** from the repository as an idiomatic framework & style exemplar.
2. **Zero-Test Repo Rule (`STOP-003`):**
   If a repository has **zero runnable tests** (e.g., a Python/Node/.NET service with no `tests/` directory), syntax-only checks like `python -m compileall` or `0 tests executed` **NEVER** satisfy `STOP-003`. You MUST first author real runnable baseline characterization tests covering the application bootstrap and affected call sites so `testsExecuted >= 1`!
3. **Synthesize Repo-Specific Tests (`P1`–`P12` + 6-Tag Developer Comments):**
   - Author native tests cleanly organized by tier (`tier-1-quick-wins`, `tier-2-track-d-major`, `tier-3-track-e-nofix-eol`) inside the repository's native test directory (zero manifest/production edits during Phase 2 — `GR-001`).
   - Mock external I/O collaborators (DB, HTTP, MQ, filesystem) while keeping the **target FOSS library 100% real** (`P2` — never mock the library under upgrade/replacement).
   - Include all **6 mandatory structured developer rationale tags** (`CVE:`, `Call-Site:`, `Return-Contract:`, `Failure-Mode:`, `Principles:`, `Rationale:`) on every generated test file and test case.
   - Capture baseline **Golden Master** assertions (`P7`) for critical outputs/JSON schemas/numeric formatting so post-upgrade differential drift is caught immediately.
   - Gate post-fix security/removal assertions behind `FOSS_VERIFY_EXPLOITS=true` (or `-Dfoss.verify.exploits=true`) / `FOSS_VERIFY_REMOVED=true` (`P10`).
4. **Run Native Baseline Tests + Manual `P12` Call-Site Mutation Sensitivity Check:**
   - Run the full native test suite (zero skip flags — `GR-003`) and confirm exit code `0` with `testsExecuted >= 1`.
   - For Track D/E (and critical Track C), prove tests genuinely exercise the call site (`P12`): temporarily introduce 1 targeted semantic mutant at the vulnerable call site (e.g., invert a guard, drop an argument, or return null/wrong value), run the targeted test to verify it **FAILS** (mutant killed), then immediately revert the production file cleanly (`git checkout -- <file>`) and verify `git status --short` shows zero production edits.
5. **Seal Baseline Tests with SHA-256 (`GR-002`):**
   - **Linux / macOS:**
     ```bash
     mkdir -p .foss-remediator
     sha256sum <generated-and-baseline-test-files> > .foss-remediator/baseline-seal.sha256
     ```
   - **Windows PowerShell:**
     ```powershell
     New-Item -ItemType Directory -Force .foss-remediator | Out-Null
     Get-FileHash <files> -Algorithm SHA256 | ForEach-Object { "$($_.Hash.ToLower())  $($_.Path)" } | Set-Content .foss-remediator/baseline-seal.sha256
     ```
   Once sealed, **never edit, weaken, or delete sealed baseline test files** during remediation (`GR-002`).

---

## Phase 3 & Phase 4 — Checkpointed 3-Tier Remediation, Dynamic OODA Builds & 9-Check Verification

### 3.1 Exact 3-Tier Branch Isolation Recipe (Guarantees Tier 2 = `T1+D`, Tier 3 = `T1` ONLY — No `T2`)

Commit your sealed baseline tests on a clean checkpoint branch `foss-baseline/<ts>` first, then isolate each tier cleanly:

1. **Tier 1 Branch (`foss-tier1/<ts>` branched from `foss-baseline/<ts>`):**
   - Apply **ONLY** Tier 1 Quick Wins: Pass 1 Parent/BOM same-major upgrades + recursive multi-module stale-override scrubbing & submodule version sync, Track B dead dependency removals, Track C internal EOL-safe minor/patch bumps, and Track A OpenVEX JSON.
   - Run the real native build + tests (`STOP-003`), saving full output to `/workspace/{repoSlug}/tier-1-quick-wins/tier-1-build.log`, export `git diff foss-baseline/<ts>..HEAD > .../pr-package/changes.patch`, copy modified files, and commit Tier 1.
2. **Tier 2 Branch (`foss-tier2/<ts>` branched from `foss-tier1/<ts>` — Cumulative `T1 + D`):**
   - Starts from verified Tier 1 so it **automatically includes ALL Tier 1 fixes**.
   - Apply Track D internal EOL-safe major upgrades + minimal surgical call-site adaptations for retired constructors/methods, removed overloads, or changed defaults (`<= 5` non-test files, `<= 150` net lines per CVE — `GR-005`).
   - Run the real native build + tests, saving full output to `/workspace/{repoSlug}/tier-2-track-d-major/tier-2-build.log`, export diff + modified files + tests into `tier-2-track-d-major/pr-package/`.
3. **Tier 3 Branch (`foss-tier3/<ts>` branched from `foss-tier1/<ts>` — `T1` ONLY, Strictly EXCLUDING Tier 2!):**
   - Branch directly from **`foss-tier1/<ts>`** (NEVER from `foss-tier2/<ts>`) so Tier 3 contains ALL Tier 1 fixes and **ZERO** Tier 2 major changes!
   - For Track E (No-Fix / EOL / External-Fix Record-Only): **do NOT edit production code** unless explicit human approval (`GR-008`) is granted. Add only Tier 3 wire-contract seam tests / removal-proof tests and detailed context-specific Remove/Replace proposals (with `External Fix Version (Record-Only)` + clickable `External Fix URL (Record-Only)` where found), run the build (`tier-3-build.log`), and export into `tier-3-track-e-nofix-eol/pr-package/`.

### 3.2 SOTA Build-Speed Optimization (Principle #15), Generous Timeouts & Dynamic OODA Pivot Loop

- **6 Universal Build-Speed Accelerators (100% `GR-003` & `STOP-003` Safe):**
  - **Work Avoidance & Two-Phase Warmup-Then-Offline:** Avoid blind `clean` during inner OODA iterations (use `clean` only when removing dead deps/classes or changing resources); after warming dependencies once, run repeated verification passes offline (`-o`, `--offline`, `--prefer-offline`, `--no-restore --no-build`, `uv sync --offline`).
  - **Fast Inner OODA -> Full Certification Gate:** Use targeted module/test slices during OODA repair loops (`-pl :mod -am`, `pytest --lf -x`, `go test ./pkg/...`, `cargo nextest run -p crate`, `dotnet test --filter`) while **ALWAYS** running the full test suite (`testsExecuted >= 1`) before marking any tier `prReady`.
  - **Ecosystem Fast Flags (Zero Test-Skipping):**
    - **Maven:** Prefer `mvnd` (if compatible), `MAVEN_OPTS="-XX:+TieredCompilation -XX:TieredStopAtLevel=1"`, `-B -ntp -nsu -T 1C -Daether.connector.basic.threads=16 -Daether.syncContext.named.factory=rwlock-local` (solo) or `file-lock` (multi-JVM), `-DreuseForks=true`, and `-Dcheckstyle.skip=true -Dspotbugs.skip=true -Dpmd.skip=true` on inner OODA trials only.
    - **Gradle 8/9:** `--configuration-cache --build-cache --parallel --watch-fs` (avoid `clean`, keep warm daemon across Tier 1/2/3 passes).
    - **Node / TS:** `pnpm install --frozen-lockfile --prefer-offline --ignore-scripts` (or `npm ci --prefer-offline --no-audit --no-fund --ignore-scripts`), `NODE_COMPILE_CACHE`, `tsgo` / `tsc --incremental`, Vitest/Jest `--maxWorkers`.
    - **Python:** **`uv`** (`uv sync --frozen --offline`, 10–100× over `pip`) + reused `.venv` + `pytest -n auto --dist=worksteal`.
    - **Go / Rust / .NET / Ruby / PHP:** Go `GOCACHE` + Go 1.25 `GOMAXPROCS` + `go test -p <N>`; Rust `RUSTC_WRAPPER=sccache` + `CARGO_INCREMENTAL=0` + `mold`/`lld` + `cargo-nextest`; .NET 3-phase `restore --locked-mode` -> `build --no-restore` -> `test --no-build --no-restore` + `DOTNET_CLI_TELEMETRY_OPTOUT=1`; Ruby `Bootsnap` + `RUBY_YJIT_ENABLE=1`; PHP `composer --prefer-dist --optimize-autoloader --no-scripts` + `ParaTest` + OPcache CLI.
  - **Fast Host I/O:** Run builds on Windows 11 Dev Drive (ReFS + Defender Performance Mode) or VM-local Linux `OverlayFS`/`ext4`/`tmpfs` rather than slow cross-boundary VM host mounts (`9p`/`drvfs`/`smb`).
- **Generous Timeouts:** Allow `15–30+` minutes for slow enterprise Maven/Gradle/Rust/multi-module builds — never kill a healthy streaming build prematurely.
- **Fail Fast on Auth/Quarantine:** Stop retrying immediately if build logs show Nexus `403` quarantine or `401` auth failures; log the quarantined coordinate and route to Track E/quarantine escalation without burning retries.
- **Dynamic OODA Pivot (Max 3 Bounded Attempts Before Rollback):** When a build/test pass fails, send the exact compiler/test excerpt to `@foss-remediation-architect` for one typed pivot:
  - `PIVOT_EXTEND_BUILD_TIMEOUT` — slow legitimate build needs more time.
  - `PIVOT_COMPANION_ALIGNMENT` — align sibling modules or Rank-1 cohesive family BOM pins.
  - `PIVOT_SPLIT_BATCH` — isolate a breaking CVE so clean Tier 1 Quick Wins still ship.
  - `PIVOT_ESCALATE_TRACK` — reclassify an incompatible "minor" bump to Track D + synthesize tests.
  - `PIVOT_CODEMOD_OR_ADAPTER` — apply bounded (`<= 5`-file) retired-method/API call-site adaptation.
  - `TERMINATE_PARTIAL_OR_ESCALATE` — after 3 bounded attempts (or if diff would exceed `GR-005`), revert cleanly to the pre-edit checkpoint (`git checkout -- ...`), preserve clean Tier 1 fixes, and escalate to Track E.

### 3.3 Mandatory 9-Check Behavioral-Parity & Blast-Radius Audit (`CI-GATE-01`..`CI-GATE-09`)

Before marking ANY tier `prReady`, verify **all 9 checks** manually (never claim `prReady` on static-only or failed builds — `STOP-003`):

1. **`CI-GATE-01` Sealed Baseline Integrity (`GR-002`):** `sha256sum -c .foss-remediator/baseline-seal.sha256` confirms `0` modified/deleted sealed baseline test files.
2. **`CI-GATE-02` Real Native Build & Tests (`STOP-003`):** Real build + test suite exited `0` with `testsExecuted >= 1`, zero skip flags (`GR-003`), and saved `tier-{1,2,3}-build.log`.
3. **`CI-GATE-03` Dual-Mode Exploit / Removal Proof (`P10`):** Re-run with `FOSS_VERIFY_EXPLOITS=true` (or `-Dfoss.verify.exploits=true`) / `FOSS_VERIFY_REMOVED=true` passing.
4. **`CI-GATE-04` Zero Static Templates & 6-Tag Comments (`GR-010v2`):** Manually inspect all generated test files: `0` static templates, `0` tautological assertions, `0` mocks of the target FOSS library (`P2`), and all 6 comment tags present.
5. **`CI-GATE-05` Call-Site-Scoped Confidence (`>= 80%`) & Failure-Mode Coverage:** Confirm generated tests guard every `CRITICAL` major-upgrade failure mode at the actual repo call site(s).
6. **`CI-GATE-06` `P12` Mutation Sensitivity:** Confirm `>= 1` call-site mutant was killed and cleanly reverted (`git diff` shows no leftover mutant).
7. **`CI-GATE-07` Golden Master Differential Parity (`P7`):** Compare before-and-after outputs; zero numeric/financial precision drift, removed schema fields, or HTTP status regressions.
8. **`CI-GATE-08` Post-Fix Rescan & Coverage Proof:** Re-run dependency tree / audit AND (when Sonatype IQ is configured) run a **live** `clm-maven-plugin:evaluate` / `nexus-iq-cli` post-remediation scan confirming CVE clearance; capture native coverage report (JaCoCo/LCOV/Coverage.py/Cobertura) if configured.
9. **`CI-GATE-09` Minimal-Impact Blast Radius (`GR-005`):** Check `git diff --stat` confirming `<= 5` non-test files and `<= 150` net non-test lines per CVE (excluding lockfile churn), zero external-only fixes applied, and zero detached corporate/grandparent POMs.

---

## Phase 5 & Phase 6 — 3-Tier PR-Ready Delivery (`/workspace/{repoSlug}`), Table-Format PR Descriptions, Independent Audit & Archive Cleanup

Organize per-repository deliverables cleanly with reports, **copy-paste-ready table-format `PR_DESCRIPTION.md` files** (Principle #13 — always use GFM Markdown tables to highlight dependency changes, modified/test files, blast radius, and build/test verification gates), and isolated build logs placed **outside** each `pr-package/` folder:

```text
/workspace/{repoSlug}/
├── {repoSlug}-cve-breakdown.md                  # Full CVE ID breakdown table (plus .csv with External Fix Record-Only columns)
├── EXECUTIVE_REVIEW_BRIEF.md                    # 1-page skeptical audit from @foss-review-summarizer (Track D/E or blastScore > 4)
├── tier-1-quick-wins/
│   ├── PR_DESCRIPTION.md                        # Mandatory GFM table-format PR description highlighting all Tier 1 changes & build gates
│   ├── TIER_1_QUICK_WINS_REPORT.md              # Required table: FQN | Type | Upgrade (Minor/Removal) | Change (from -> to) | CVE IDs
│   ├── tier-1-build.log                         # Isolated Tier 1 real build + test log
│   └── pr-package/                              # changes.patch + modified-files/ + tests/tier-1-quick-wins/
├── tier-2-track-d-major/
│   ├── PR_DESCRIPTION.md                        # Mandatory GFM table-format PR description highlighting Tier 1 + Track D major changes
│   ├── TIER_2_TRACK_D_MAJOR_REPORT.md           # Tier 1 + Track D call-site context, failure modes, retired-method fixes & test rationale
│   ├── tier-2-build.log                         # Isolated Tier 2 real build + test log
│   └── pr-package/                              # Cumulative (Tier 1 + Track D) changes.patch + modified-files/ + tests/tier-2-track-d-major/
└── tier-3-track-e-nofix-eol/
    ├── PR_DESCRIPTION.md                        # Mandatory GFM table-format PR description highlighting Tier 1 + Track E / Record-Only External Fixes
    ├── TIER_3_TRACK_E_NOFIX_EOL_REPORT.md       # Tier 1 ONLY (NO Tier 2) + Track E context-specific Remove/Replace + External Fix (Record-Only) URL
    ├── tier-3-build.log                         # Isolated Tier 3 real build + test log
    └── pr-package/                              # Tier 1 + Track E seam tests/proposals (strictly excluding Tier 2)
```

### Independent Adversarial Review & Verified Archive Cleanup

1. **Adversarial Review (`@foss-review-summarizer`):** For Track D/E, recovered builds, or `blastScore > 4`, invoke read-only `@foss-review-summarizer` to audit `git diff`, build logs, seal hashes, and generated test files and emit `EXECUTIVE_REVIEW_BRIEF.md`.
2. **Extreme Archive Compression & Verified Cleanup:** Compress `/workspace/{repoSlug}` with the strongest available compressor, verify the archive integrity and SHA-256 digest **before** deleting the uncompressed folder:
   ```bash
   # Prefer xz -9e, fallback to zstd --ultra -22, fallback to gzip -9
   tar -C /workspace -cJf "/workspace/${repoSlug}.tar.xz" "${repoSlug}" \
     && tar -tJf "/workspace/${repoSlug}.tar.xz" >/dev/null \
     && sha256sum "/workspace/${repoSlug}.tar.xz" > "/workspace/${repoSlug}.tar.xz.sha256" \
     && rm -rf "/workspace/${repoSlug}"
   ```
3. **Human-in-the-Loop Stop:** Present the per-tier PR readiness status, `EXECUTIVE_REVIEW_BRIEF.md`, any Corporate Parent Escalation XML patches, and any Record-Only External Fix URLs requiring Nexus onboarding, then stop cleanly for human PR & CAB sign-off.

---

## Multi-Repo Sequential Execution (Standalone Portfolio Guidance)

When remediating multiple repositories in Standalone Mode (without automated parallel orchestration):
1. **Order Parent/BOM Repos First:** Inspect `<parent>` coordinates across target repos and remediate shared Parent POM / BOM repos first, then downstream consumer repos.
2. **Process One Repo at a Time:** Run Phases 0–6 cleanly per repo into `/workspace/{repoSlug}` so context windows stay clean and diff blast budgets never collide.
3. **Senior Roll-Up Without Guessing:** When summarizing across repos, report only observed counts (repos scanned, Critical/High CVEs, Tier 1 Quick Wins vs. Tier 2 Major vs. Tier 3 No-Fix/EOL, build-verified vs. blocked). **Do NOT invent RAG status colors or Value Stream labels** unless explicitly provided by the user.
