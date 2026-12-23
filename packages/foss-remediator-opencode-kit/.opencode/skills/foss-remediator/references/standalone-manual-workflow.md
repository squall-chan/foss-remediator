# Standalone Manual Workflow (Native CLI Tools)

Execute every phase of the FOSS remediation methodology end-to-end using standard developer CLI tools (`git`, `rg`/`grep`, ecosystem build tools, `curl`, `sha256sum`, `tar`). Every phase of the FOSS remediation methodology runs end-to-end with standard developer CLI tools (`git`, `rg`/`grep`, ecosystem build tools, `curl`, `sha256sum`, `tar`).

> **Expected Trade-off:** Standalone mode delivers the exact same engineering discipline, 3-tier PR isolation, and `P1`–`P12` test quality, but executes **sequentially** (one repo / CVE pass at a time), consumes significantly more LLM tokens, and relies on **strict agent self-enforcement** of guardrails `GR-001`–`GR-010v2` and `STOP-003` (plus shell deny rules if configured in `opencode.json`).

---

## Phase 0 — Pre-Flight & Safe Branch Isolation

1. **Verify toolchain & clean working tree** (never commit directly to `main` or `master`):
   ```bash
   git status --short
   git fetch origin main && git checkout -b foss-remediate/$(date +%Y%m%d-%H%M%S) origin/main
   ```
   *(If the repository uses `master` instead of `main`, branch from `origin/master`.)*
2. **Detect ecosystem & verify native build tools exist** before editing anything:
   - **Java (Maven / Gradle):** `java -version`, `./mvnw -v` (or `mvn -v`), `./gradlew -v`
   - **Node / TS:** `node -v`, `npm -v` / `pnpm -v` / `yarn -v`
   - **Python:** `python --version`, `pytest --version`, `pip --version`
   - **Go / .NET / Rust:** `go version`, `dotnet --version`, `cargo --version`
3. **Read repository guidance:** Check `Agent.md` (if present) for internal Sonatype IQ URL, internal Nexus/Artifactory URLs, Confluence architecture links, and repo-specific build notes. **Never read or print secrets** (`.env`, `*.p12`, `*.jks`, private keys — `GR-004`).

---

## Phase 1 — Polyglot Discovery, Reachability & 5-Track Triage

1. **Inspect full dependency graph (direct + transitive + Multi-Level Parent POMs & BOMs):**
   - **Maven:** Run `./mvnw dependency:tree -DoutputType=text` AND `./mvnw help:effective-pom -Doutput=.foss-remediator/effective-pom.xml` whenever a repo has **multiple levels of `<parent>` POMs** (e.g., `leaf-module -> sub-parent -> root -> squad-parent -> corp-parent -> spring-boot-starter-parent`). Remember Maven's closest-first precedence:
     - Child `<properties>` override ancestor `<parent>` properties, **but NEVER penetrate opaque `<scope>import</scope>` BOMs or closer literal `<dependencyManagement>` pins** (and fail closed to Rank-1 child `<dependencyManagement>` whenever an intermediate parent is unresolved!).
     - Inspect all nested `<modules>` recursively (`root -> sub-parent -> leaf`), never detach corporate/grandparent POMs, and preserve `${revision}` CI-friendly versions.
   - **Gradle:** `./gradlew dependencies`
   - **Node:** `npm ls --all` (or `pnpm list --depth Infinity`) and `npm audit --json`
   - **Python:** `pip list --format=json` (or `pipdeptree`)
   - **Go / .NET / Rust:** `go list -m all`, `dotnet list package --include-transitive`, `cargo tree`
2. **Discover CVEs (Internal IQ REST API First -> Mandatory `clm-maven-plugin:evaluate` Build Fallback -> Public Failover):**
   - If an internal Sonatype IQ Server URL is configured in `Agent.md` and credentials are supplied via environment variables:
     1. Query the Sonatype IQ REST API v2 first (`/api/v2/applications`, `/reports`, `/raw`, `/policy`, and Component Remediation API v2).
     2. **If obtaining the Sonatype IQ report via REST API fails** (HTTP error, 403/404, timeout, missing scan, or stale report), **automatically fall back to running the Maven build plugin** (`mvn com.sonatype.clm:clm-maven-plugin:evaluate -Dclm.serverUrl=... -Dclm.applicationId=... -Dclm.stage=build`)—or `nexus-iq-cli` for non-Maven repos—to generate a fresh Sonatype IQ report.
     3. Inspect **all** IQ remediation versions (`next-non-failing`, `next-no-violations`, `suggestedVersionChanges`, and per-issue fixed ranges) and resolve parent-managed Maven versions before classifying tracks so **every available same-major minor/patch fix lands in Tier 1 Quick Wins**.
   - Otherwise (no IQ server / offline), accept a user-provided SCA CSV/JSON report, run ecosystem audit (`npm audit`, `pip-audit`, `govulncheck`, `dotnet list package --vulnerable`), or query public OSV (`https://api.osv.dev/v1/query`), NVD, CISA KEV, and FIRST EPSS.
3. **Verify Reachability Fail-Closed (Never Bulk-Read the Whole Repo):**
   - Search only targeted package/symbol imports and call sites using `rg` / `grep`:
     ```bash
     rg -n "<package-or-symbol-pattern>" src/ app/ lib/ config/
     ```
   - Also scan non-code runtime wiring (`*.xml`, `*.yml`, `*.yaml`, `*.properties`, `META-INF/services/*`, templates) because Spring XML/YAML, SPI, and deserialization gadgets can trigger without direct imports.
   - If unsure whether a dynamic loader or reflection invokes the symbol, **fail closed** (treat as `REACHABLE`, never emit a false Track A OpenVEX).
4. **Verify Fixed Version, External Fix URL & `>= 3`-Month EOL Horizon (`GR-009`):**
   - Check internal Nexus/Artifactory first (if configured) so quarantined or missing versions are excluded.
   - **ONLY if NO internal fix version exists** in internal Nexus/Artifactory, try best-effort to find an external fix version through reliable sources (OSV.dev, NVD, GitHub Advisories, Maven Central `central.sonatype.com`, `npmjs.com`, `pypi.org`, `pkg.go.dev`, `nuget.org`, `crates.io`) and **RECORD ONLY** both the external fix version and clickable source/package URL in the Tier 3 / CVE breakdown report — **do NOT apply external-only fix versions to manifests or code** (wait for internal Nexus mirror/unblock). Skip external lookup whenever an internal fix already exists.
   - Check remaining OSS support on `https://endoflife.date/api/<product>.json` (or vendor release docs). Reject any candidate version with `< 90` days remaining OSS EOL.
5. **Assign One Track per CVE** per [remediation-tracks-and-eol.md](remediation-tracks-and-eol.md):
   - **Track A (`OPENVEX_NOT_AFFECTED`):** Used package, `0` reachable paths to vulnerable symbols -> write OpenVEX v0.2.0 JSON (`0` code edits).
   - **Track B (`DEAD_DEPENDENCY_REMOVAL`):** `0` source references and `0` transitive dependents -> Tier 1 Quick Win.
   - **Track C (`MINOR_OR_PATCH_UPGRADE`):** Same-major EOL-safe fixed version exists -> Tier 1 Quick Win.
   - **Track D (`MAJOR_UPGRADE_DEEP_DIVE`):** Requires major version jump or `< 3m` EOL major line -> Tier 2 (requires Phase 1.5 impact analysis + LLM tests before manifest edit, `GR-007`).
   - **Track E (`NO_FIX_REMEDIATION_PLAN`):** No EOL-safe upstream fix -> Tier 3 proposal only; **STOP before editing production code** until human approval (`GR-008`).

---

## Phase 1.5 & Phase 2 — Context-Backed LLM Test Synthesis, Mutation Check & Baseline Lock

1. **Extract Exact Call-Site Context (NEVER Use Static Templates — `GR-010v2`):**
   - For every Track D/E CVE (and any risky Track C CVE), inspect `±12` lines around every call site (`rg -n -C 12`), capturing:
     1. Exact `file:line`, enclosing class/function, invoked library method, and passed arguments/option keys,
     2. Downstream **return-value usage** (fields read, casts, null guards, HTTP/response checks),
     3. Surrounding `if`/guard branches and `try/catch` error handling,
     4. Known major-upgrade breaking API changes, retired methods, and silent default shifts for the target library,
     5. One existing test file from the repository as an idiomatic style exemplar.
2. **Synthesize Repo-Specific Tests (`P1`–`P12` + 6-Tag Developer Comments):**
   - Author native tests matching the repository's existing test framework under the standard test directory (never edit production code or manifests during Phase 2 — `GR-001`).
   - Mock external I/O collaborators (DB, HTTP, MQ, filesystem) while keeping the **target FOSS library 100% real** (`P2`).
   - Include the mandatory **6-tag developer header comment** (`CVE:`, `Call-Site:`, `Return-Contract:`, `Failure-Mode:`, `Principles:`, `Rationale:`) on every generated test file and test case.
   - Gate post-fix security/removal assertions behind `FOSS_VERIFY_EXPLOITS=true` (or `-Dfoss.verify.exploits=true`) / `FOSS_VERIFY_REMOVED=true` so baseline passes before the upgrade and proves mitigation after.
3. **Run Baseline Tests + Manual `P12` Call-Site Mutation Sensitivity Check:**
   - Run the real native test suite (zero skip flags — `GR-003`) and confirm exit code `0`.
   - For Track D/E (or critical Track C), prove the new tests genuinely exercise the call site (`P12`): temporarily introduce 1 targeted mutant at the call site (e.g., flip a guard or return null/wrong value), run the targeted test to verify it **FAILS** (mutant killed), then immediately revert the production file cleanly with `git checkout -- <file>`.
4. **Seal Baseline Tests with SHA-256 (`GR-002`):**
   ```bash
   mkdir -p .foss-remediator
   sha256sum <generated-and-baseline-test-files> > .foss-remediator/baseline-seal.sha256
   ```
   *(On Windows PowerShell: `Get-FileHash <files> -Algorithm SHA256`.)* Once sealed, **never edit or weaken sealed baseline test files** during remediation (`GR-002`).

---

## Phase 3 & Phase 4 — Checkpointed Minimal Remediation, Dynamic OODA Builds & 5-Oracle Verification

1. **Create a Git Rollback Checkpoint** before modifying any manifest or source file:
   ```bash
   git stash push -u -m "foss-checkpoint-pre-remediation" -- <untracked-or-wip> || git tag foss-checkpoint-pre-edit
   ```
   *(Or record `git rev-parse HEAD` after committing the sealed baseline tests on your remediation branch.)*
2. **Apply Minimal-Impact Edits (`GR-005`: `<= 5` non-test files, `<= 150` net non-test lines):**
   - **Pass 1 (Tier 1 Quick Wins):** Upgrade `<parent>` / imported BOMs first, remove verified dead dependencies (Track B), and apply same-major minor/patch bumps (Track C).
   - **Pass 2 (Tier 2 Track D Major):** Upgrade the major version and apply minimal surgical fixes for retired constructors/methods, removed overloads, or changed defaults grounded in compiler errors and call-site contracts.
   - **Pass 3 (Tier 3 Track E No-Fix/EOL):** Keep `Tier 1` fixes ONLY (strictly exclude Tier 2 changes); document the 5-option removal/replacement strategy + wire-contract seam tests without editing production code unless explicitly approved (`GR-008`).
3. **Run Real Native Builds with Generous Timeouts & Dynamic OODA Pivots (`STOP-003`):**
   - Allow `15–20+` minutes for slow enterprise builds (never declare timeout failures prematurely while compiler/test output is streaming).
   - If a build fails, diagnose the root cause from the compiler/test log and pivot cleanly instead of thrashing:
     - Slow build -> extend timeout.
     - Incompatible batch -> split batch to preserve clean Tier 1 Quick Wins.
     - Binary-incompatible minor -> escalate to Track D with tests.
     - Unrecoverable after 3 bounded attempts -> revert cleanly (`git checkout -- ...`) and escalate to Track E proposal.
4. **Verify All 5 Oracles Before Marking Any Tier `prReady`:**
   1. **Clean Native Build & Full Test Suite:** exit code `0`, zero `-DskipTests` / `--no-verify`, full log saved to `tier-{1,2,3}-build.log`.
   2. **Sealed Baseline Integrity:** `sha256sum -c .foss-remediator/baseline-seal.sha256` passes with `0` modified/deleted baseline tests (`GR-002`).
   3. **Dual-Mode Exploit / Removal Proof:** Re-run with `FOSS_VERIFY_EXPLOITS=true` (or `FOSS_VERIFY_REMOVED=true`) passing (`P10`).
   4. **Post-Fix Dependency Rescan:** Re-run native dependency tree / audit / IQ scan confirming vulnerable versions are resolved or covered by OpenVEX.
   5. **Blast-Radius Audit (`GR-005`):** Check `git diff --stat` confirming `<= 5` non-test files and `<= 150` net non-test lines per CVE.

---

## Phase 5 — 3-Tier PR-Ready Delivery (`/workspace/{repoSlug}`) & Archive Cleanup

Organize per-repository deliverables cleanly outside each `pr-package/` folder:

```text
/workspace/{repoSlug}/
├── {repoSlug}-cve-breakdown.md                  # Full CVE ID breakdown table (plus .csv, or .xlsx if local Python/Node spreadsheet tool exists)
├── tier-1-quick-wins/
│   ├── TIER_1_QUICK_WINS_REPORT.md              # Required table: FQN | Type | Upgrade (Minor/Removal) | Change (from -> to)
│   ├── tier-1-build.log                         # Isolated Tier 1 real build + test log
│   └── pr-package/                              # Git patch / changed files + tests/tier-1-quick-wins/
├── tier-2-track-d-major/
│   ├── TIER_2_TRACK_D_MAJOR_REPORT.md           # Tier 1 + Track D call-site context, failure modes, retired-method fixes & test rationale
│   ├── tier-2-build.log                         # Isolated Tier 2 real build + test log
│   └── pr-package/                              # Cumulative (Tier 1 + Track D) patch + tests/tier-2-track-d-major/
└── tier-3-track-e-nofix-eol/
    ├── TIER_3_TRACK_E_NOFIX_EOL_REPORT.md       # Tier 1 ONLY (NO Tier 2) + Track E context-specific Remove/Replace analysis
    ├── tier-3-build.log                         # Isolated Tier 3 real build + test log
    └── pr-package/                              # Tier 1 + Track E seam tests/proposals (strictly excluding Tier 2)
```

When all tiers are verified, compress the bundle using the strongest available compressor and remove the uncompressed directory to reclaim disk space:

```bash
# Prefer xz -9e, fallback to zstd -22, fallback to gzip -9
tar -C /workspace -cJf "/workspace/${repoSlug}.tar.xz" "${repoSlug}" && rm -rf "/workspace/${repoSlug}"
```

Stop cleanly for human PR review and CAB sign-off (`HITL`).
