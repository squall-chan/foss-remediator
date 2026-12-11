# Polyglot Minimal-Impact FOSS Vulnerability Remediation Framework Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a polyglot, minimal-impact, OpenCode-native FOSS vulnerability remediation framework (plugin guardrails, custom tools, skills, agents, slash commands, deterministic CLI harness, pluggable ecosystem adapters) and verify it end-to-end on a runnable naive-MVC Java Spring Boot banking application driven by a CI SAST/SCA CSV spreadsheet.

**Architecture:** Two-layer polyglot architecture separating language-agnostic governance (`.opencode/` extensions + `harness/` deterministic policy/state/source-map/VEX/Golden-Master/impact/evidence engine) from pluggable 6-hook ecosystem adapters (`adapters/java-maven/` fully runnable + `node-npm`, `python-pip`, `dotnet-nuget` blueprints). Every CVE flows through a per-CVE state machine with SemVer minor-first + ≥ 3-month EOL horizon routing, dependency-ranked source maps (≤ 1,500-token slices), ACI log compaction (≤ 80 lines), checkpoint rollback (max 3 repair attempts), and hard OpenCode plugin guardrails (`GR-001`–`GR-009`).

**Tech Stack:** Node.js (ESM `.mjs`, built-in `node:test`), TypeScript (`.opencode/plugins/`, `.opencode/tools/`), Java 17, Spring Boot 3.2.5 (`application.properties`, Spring Data JPA, H2, MockMvc, Maven Wrapper), OpenVEX v0.2.0, CycloneDX 1.5.

**Spec:** [2026-12-11-foss-remediator-design.md](../specs/2026-12-11-foss-remediator-design.md)

## Global Constraints

- **Zero big-bang refactoring:** Never refactor naive MVC into Hexagonal/DDD inside a remediation change set; enforce per-CVE blast-radius budget (`maxNonTestFiles = 5`, `maxNetLines = 150`).
- **Minimum 3+ month EOL horizon:** Reject any upgrade target whose OSS `eolDate` is `< 90` days (`minEolMonths = 3`) from evaluation date (`GR-009`).
- **SemVer minor-first policy:** Always try latest EOL-safe minor/patch in same major version line first (Track C); major jumps require deep coverage/impact analysis + supplemented test proposal (`GR-007`); no-fix CVEs output a 5-option remediation plan and pause at `PROPOSAL_READY` (`GR-008`).
- **Cross-platform Windows/Linux compatibility:** All harness/adapter code must use Node.js ESM (`path`, `child_process` without bash-only assumptions) and work on Windows PowerShell 5.1 with JDK 17 + Node.js + Git (no global `mvn` assumed).
- **Offline / air-gapped banking readiness:** All CVE enrichment, reachability analysis, Golden Master diffing, exploit PoCs, and OpenVEX/evidence generation must work offline without requiring external SaaS API keys.
- **Context efficiency (ACI):** `repo-map.mjs` slices default to `<= 1,500` tokens; build/test stdout goes to `.foss-remediator/logs/` and tools return structured digests (`<= 80` lines).
- **OpenCode native format:** Valid `opencode.json`, `.opencode/plugins/*.ts`, `.opencode/tools/*.ts`, `.opencode/skills/*/SKILL.md`, `.opencode/agents/*.md`, `.opencode/commands/*.md`.

## Review Focus

1. **Malformed or messy CI CSV inputs** (UTF-8 BOM, CRLF line endings, quoted fields with commas, aliased headers like `Repository URL` / `CVE Number`, duplicate `(repo, cve)` rows, blank lines) — `csv-intake.mjs` must parse cleanly, deduplicate, and preserve row diagnostics without crashing (pinned in Task 2).
2. **Imminent-EOL target rejection across minor/major boundaries** (e.g., Spring Boot `4.0.x` whose EOL is `< 90` days away while `4.1.x` has `>= 90` days, AND a library where ALL fixed versions are imminent-EOL) — `sca-normalizer.mjs` must skip imminent-EOL candidates, log `rejectedImminentEol[]`, select the next safe version, or escalate to Track E (pinned in Task 2).
3. **Conservative reachability when symbol mapping is missing or reflection is present** — `java-maven/adapter.mjs` must return `POTENTIALLY_REACHABLE` (never false `UNREACHABLE`) when a referenced package has no known symbol pattern or matches dynamic reflection/config sinks (pinned in Task 3).
4. **Non-git workspace & Windows path normalization in policy/blast-radius checks** — `policy-engine.mjs` and `blast-radius.mjs` must handle Windows backslashes (`\`), hub-mode subdirectory targets (without blocking edits to `foss-remediator`'s own `package.json`), and non-git temp directories via snapshot fallback (pinned in Tasks 4 & 5).
5. **Bounded retry exhaustion and clean checkpoint rollback** — when verification fails 3 times (`MAX_REPAIR_ATTEMPTS = 3`), the rollback engine must restore modified files back to `BASELINE_LOCKED` without touching sealed baseline test files, and transition cleanly to `PROPOSAL_READY` (`ESCALATED_REMEDIATION_PLAN`) (pinned in Task 4).

---

### Task 1: Workspace Foundation, Air-Gapped Data Catalogs, ACI Logger, & State Machine

**Files:**
- Create: `.gitignore`
- Create: `package.json`
- Create: `harness/data/cve-catalog.json`
- Create: `harness/data/eol-lifecycle.json`
- Create: `harness/data/vulnerable-symbols.json`
- Create: `harness/lib/aci-logger.mjs`
- Create: `harness/lib/state-machine.mjs`
- Test: `harness/tests/state-machine.test.mjs`

**Interfaces:**
- Produces:
  - `compactToolOutput({ logDir, phase, rawStdout, rawStderr, exitCode, maxLines = 80 }) -> { logPath, summaryLines: string[], errorHighlights: string[], exitCode }` in `harness/lib/aci-logger.mjs`
  - `PHASES`, `TRACKS`, `initSession(targetDir, { ecosystem, policy })`, `loadState(targetDir)`, `saveState(targetDir, state)`, `registerCve(targetDir, cveRecord)`, `transitionPhase(targetDir, cveId, nextPhase, patch)`, `sealBaselineFiles(targetDir, cveId, filesWithHashes)`, `appendAuditLog(targetDir, entry)` in `harness/lib/state-machine.mjs`

- [ ] **Step 1: Initialize git repo, `.gitignore`, and root `package.json`**

Configure `package.json` with `"type": "module"`, zero required runtime dependencies for `harness/`, and scripts: `"test": "node --test harness/tests/*.test.mjs"`, `"demo": "node harness/run-java-demo.mjs"`. Add `.gitignore` excluding `node_modules/`, `.foss-remediator/workspaces/`, `.foss-remediator/logs/`, `target/`, `*.log`.

- [ ] **Step 2: Create air-gapped catalogs in `harness/data/`**

Populate:
- `cve-catalog.json`: structured entries for `CVE-2022-42889` (`commons-text` 1.9 → 1.12.0), `CVE-2022-1471` (`snakeyaml` 1.33 → 2.2, breaking changes list), `CVE-2021-29425` (`commons-io` 2.6 → 2.16.1), `CVE-2015-7501` (`commons-collections` 3.2.1 → 3.2.2), `CVE-2014-3577` (`commons-httpclient` 3.1, `eol: true`, `fixedVersions: []`, `recommendedAlternatives: ["java.net.http.HttpClient", "org.springframework.web.client.RestClient", "org.apache.httpcomponents.client5:httpclient5"]`), plus a Spring Boot test fixture CVE (`CVE-2025-99999` on `org.springframework.boot:spring-boot-starter-web` with candidate fixes `4.0.2` and `4.1.1`) and sample Node/Python/.NET CVEs (`CVE-2024-29041` Express, `CVE-2023-32681` requests, `CVE-2024-21907` Newtonsoft.Json).
- `eol-lifecycle.json`: version-line `eolDate` mappings including `org.springframework.boot` (`3.2` EOL `2025-06-30`, `3.4` EOL `2026-06-30`, `4.0` EOL `2027-01-15` — imminent `< 90 days` from `2026-12-11`!, `4.1` EOL `2027-12-31` — `>= 90 days` safe!), `org.yaml:snakeyaml` (`1.x` EOL `2023-02-28`, `2.x` active `2029-12-31`), `org.apache.commons:commons-text` (`1.x` active `2029-12-31`), `commons-httpclient:commons-httpclient` (`3.x` EOL `2011-01-01`), plus Node.js/Python/.NET LTS lines.
- `vulnerable-symbols.json`: symbol regex/method signatures and reflection sink hints per CVE (e.g., `CVE-2021-29425` → `FilenameUtils.normalize`, `CVE-2022-1471` → `new Yaml`, `Constructor`, `Yaml.load`, `CVE-2022-42889` → `StringSubstitutor.createInterpolator`, `CVE-2014-3577` → `HttpClient`, `StrictSSLProtocolSocketFactory`, `ProtocolSocketFactory`).

- [ ] **Step 3: Write failing tests in `harness/tests/state-machine.test.mjs`**

Test:
- `initSession` creates `.foss-remediator/state.json` with default policy (`maxNonTestFiles: 5`, `maxNetLines: 150`, `minEolMonths: 3`, `maxRepairAttempts: 3`).
- Valid transitions (`IDLE -> TRIAGED -> IMPACT_ASSESSED -> BASELINE_LOCKED -> REMEDIATED -> VERIFIED -> EVIDENCE_READY`) succeed; invalid jumps (`TRIAGED -> REMEDIATED` directly) throw an Error.
- `sealBaselineFiles` stores SHA-256 hashes per CVE and updates `sealedBaselineFiles`.
- `compactToolOutput` writes full 300-line output to `.foss-remediator/logs/` and returns `summaryLines.length <= 80` preserving error highlights.

- [ ] **Step 4: Run test to verify it fails**

Run: `node --test harness/tests/state-machine.test.mjs`
Expected: FAIL (modules not found).

- [ ] **Step 5: Implement `harness/lib/aci-logger.mjs` and `harness/lib/state-machine.mjs`**

Implement atomic JSON state persistence, strict transition table enforcement, SHA-256 sealing, append-only JSONL audit logging, and ACI log compaction.

- [ ] **Step 6: Run test to verify it passes and commit**

Run: `node --test harness/tests/state-machine.test.mjs`
Expected: PASS. Commit foundational files.

---

### Task 2: CI CSV Portfolio Intake, Repo Isolation Manager, & SemVer/EOL-Safe SCA Normalizer

**Files:**
- Create: `harness/lib/csv-intake.mjs`
- Create: `harness/lib/repo-manager.mjs`
- Create: `harness/lib/sca-normalizer.mjs`
- Test: `harness/tests/csv-intake.test.mjs`
- Test: `harness/tests/sca-normalizer.test.mjs`

**Interfaces:**
- Consumes: `harness/data/cve-catalog.json`, `harness/data/eol-lifecycle.json`, `harness/data/vulnerable-symbols.json`
- Produces:
  - `parseCiCsv(csvText) -> { rows: NormalizedCsvRow[], warnings: string[] }`, `groupByRepo(rows) -> Map<repoUrl, NormalizedCsvRow[]>`, `writePortfolioReport(outDir, records) -> { csvPath, summaryPath }` in `harness/lib/csv-intake.mjs`
  - `acquireRepo(repoUrl, { workRoot, repoMap, runId, branchPrefix }) -> { repoDir, branch, sourceMode }` in `harness/lib/repo-manager.mjs`
  - `normalizeScaInput(rawInput, { format, repoInventory, referenceDate, minEolMonths }) -> EnrichedFinding[]`, `compareVersions(a, b) -> -1 | 0 | 1`, `selectTargetVersion({ packageKey, installedVersion, fixedVersions, referenceDate, minEolMonths, eolCatalog }) -> { selectedVersion, upgradeKind: 'SAME_MAJOR' | 'MAJOR' | 'NONE', rejectedImminentEol: Array<{version, eolDate, remainingDays}> }`, `classifyTrack(finding, reachabilityResult, { referenceDate, minEolMonths }) -> { track, tier, reason, targetVersion, rejectedImminentEol }` in `harness/lib/sca-normalizer.mjs`

- [ ] **Step 1: Write failing tests in `harness/tests/csv-intake.test.mjs` and `harness/tests/sca-normalizer.test.mjs`**

Tests must assert:
- `parseCiCsv`: handles minimal 2-column `github_url,cve_id`, UTF-8 BOM + CRLF + quoted fields with commas, header aliases (`Repository URL`, `CVE Number`), blank rows, and deduplication of identical `(repoUrl, cveId)`.
- `groupByRepo`: groups 5 CVEs for 1 GitHub URL into a single repo entry.
- `selectTargetVersion` (Review Focus #2):
  - `commons-text` `1.9` with fixes `["1.10.0", "1.12.0"]` → selects `1.12.0` (`SAME_MAJOR` → Track C minor-first).
  - `snakeyaml` `1.33` with fixes `["2.0", "2.2"]` → selects `2.2` (`MAJOR` → Track D major deep-dive).
  - `org.springframework.boot` `3.4.5` with fixes `["4.0.2", "4.1.1"]` on `2026-12-11` (`minEolMonths = 3`) → rejects `4.0.2` (`eolDate: 2027-01-15`, 35 days remaining < 90) into `rejectedImminentEol` and selects `4.1.1` (`>= 90` days)!
  - `commons-httpclient` `3.1` with `fixedVersions: []` → `selectedVersion: null`, `upgradeKind: 'NONE'` → Track E (`NO_FIX_REMEDIATION_PLAN`).
  - Library where ALL fixed versions are imminent-EOL → escalates to Track E with `rejectedImminentEol` populated.
- `normalizeScaInput`: normalizes CSV rows, CycloneDX, OSV JSON, Trivy JSON, SARIF, and custom `sca-report.json` into a single canonical schema with KEV+EPSS+CVSS priority scoring.

- [ ] **Step 2: Run tests to verify they fail**

Run: `node --test harness/tests/csv-intake.test.mjs harness/tests/sca-normalizer.test.mjs`
Expected: FAIL.

- [ ] **Step 3: Implement `csv-intake.mjs`, `repo-manager.mjs`, and `sca-normalizer.mjs`**

Implement RFC-4180 CSV parser/writer, `--repo-map` + git clone/branch isolation (`foss-remediate/<run-id>`), version comparator (SemVer + Maven qualifiers), ≥ 3-month EOL lifecycle filter, and 5-track router.

- [ ] **Step 4: Run tests to verify they pass and commit**

Run: `node --test harness/tests/csv-intake.test.mjs harness/tests/sca-normalizer.test.mjs`
Expected: PASS. Commit Task 2.

---

### Task 3: Dependency-Ranked Repository Source Map & Pluggable Ecosystem Adapters

**Files:**
- Create: `harness/lib/repo-map.mjs`
- Create: `harness/lib/adapter-loader.mjs`
- Create: `adapters/schema/adapter.schema.json`
- Create: `adapters/java-maven/adapter.json`
- Create: `adapters/java-maven/adapter.mjs`
- Create: `adapters/java-maven/SKILL-SUPPLEMENT.md`
- Create: `adapters/node-npm/adapter.json`
- Create: `adapters/node-npm/adapter.mjs`
- Create: `adapters/node-npm/SKILL-SUPPLEMENT.md`
- Create: `adapters/python-pip/adapter.json`
- Create: `adapters/python-pip/adapter.mjs`
- Create: `adapters/python-pip/SKILL-SUPPLEMENT.md`
- Create: `adapters/dotnet-nuget/adapter.json`
- Create: `adapters/dotnet-nuget/adapter.mjs`
- Create: `adapters/dotnet-nuget/SKILL-SUPPLEMENT.md`
- Test: `harness/tests/repo-map.test.mjs`
- Test: `harness/tests/java-adapter.test.mjs`

**Interfaces:**
- Consumes: `harness/lib/aci-logger.mjs`, `harness/data/vulnerable-symbols.json`
- Produces:
  - `buildRepoMap(repoDir, { ecosystem }) -> RepoMap`, `queryDependencySlice(repoMap, { packageHints, symbolPatterns, maxTokens = 1500 }) -> { estimatedTokens, truncated, callSites, reachingEndpoints, coveringTests, snippets }`, `getCoverageMap(repoMap, targetFiles) -> { coveredFiles, uncoveredFiles, coverageRatio, details }` in `harness/lib/repo-map.mjs`
  - `loadAdapter(ecosystemId)`, `detectAdapter(repoDir) -> { ecosystem, adapter, metadata, detection }` in `harness/lib/adapter-loader.mjs`
  - 6-hook adapter contract (`detect`, `inventory`, `reachability`, `characterize`, `remediate`, `verify`) across all 4 adapters.

- [ ] **Step 1: Write failing tests in `harness/tests/repo-map.test.mjs` and `harness/tests/java-adapter.test.mjs`**

Tests must assert:
- `buildRepoMap` indexes roles (`controller`, `service`, `repository`, `config`, `test`, `manifest`), HTTP endpoints (`@PostMapping`/`@GetMapping`, Express/FastAPI/ASP.NET routes), imports, class/method line ranges, and persists cached `.foss-remediator/repo-map.json` keyed by file SHA-256.
- `queryDependencySlice` ranks files by call-graph centrality + endpoint proximity and strictly enforces `estimatedTokens <= maxTokens` (e.g., `maxTokens: 400` triggers truncation without blowing the budget).
- `java-maven` adapter:
  - `detect()` recognizes `pom.xml` with confidence `1.0`.
  - `inventory()` parses `pom.xml` properties (`${snakeyaml.version}` resolution) and dependencies into CycloneDX 1.5 component records.
  - `reachability()` returns `REACHABLE` for `snakeyaml` when `new Yaml(...)` is called, `UNREACHABLE` for `commons-io` when only `FileUtils` is called and `FilenameUtils.normalize` has 0 sites, `DEAD` (`UNREACHABLE` + `packageReferenceCount === 0`) for unused `commons-collections`, and **conservatively `POTENTIALLY_REACHABLE`** when symbol metadata is absent or reflection (`Class.forName`) is detected (Review Focus #3).
  - `remediate()` performs deterministic `pom.xml` dependency removal (Tier 1) and version bump / property update (Tier 2) cleanly.
- `node-npm`, `python-pip`, and `dotnet-nuget` adapters pass `detect()`, `inventory()`, and `reachability()` against synthetic temp fixtures.

- [ ] **Step 2: Run tests to verify they fail**

Run: `node --test harness/tests/repo-map.test.mjs harness/tests/java-adapter.test.mjs`
Expected: FAIL.

- [ ] **Step 3: Implement `repo-map.mjs`, `adapter-loader.mjs`, `adapter.schema.json`, and all 4 adapters**

Implement polyglot source indexer with centrality ranking, token-capped slicer, full `java-maven` adapter (with Windows `mvnw.cmd` / Unix `./mvnw` resolution, `pom.xml` property interpolation, transitive conflict check via `dependency:tree` when available), and runnable static-analysis blueprints for `node-npm`, `python-pip`, and `dotnet-nuget`.

- [ ] **Step 4: Run tests to verify they pass and commit**

Run: `node --test harness/tests/repo-map.test.mjs harness/tests/java-adapter.test.mjs`
Expected: PASS. Commit Task 3.

---

### Task 4: Impact/Coverage Deep-Dive, OpenVEX, Golden Master Oracle, Blast-Radius/Checkpoint Rollback, & Evidence Bundler

**Files:**
- Create: `harness/lib/impact-analyzer.mjs`
- Create: `harness/lib/openvex.mjs`
- Create: `harness/lib/golden-master.mjs`
- Create: `harness/lib/blast-radius.mjs`
- Create: `harness/lib/evidence-bundler.mjs`
- Test: `harness/tests/impact-analyzer.test.mjs`
- Test: `harness/tests/openvex.test.mjs`
- Test: `harness/tests/golden-master.test.mjs`
- Test: `harness/tests/blast-radius.test.mjs`

**Interfaces:**
- Consumes: `harness/lib/repo-map.mjs`, `harness/lib/state-machine.mjs`
- Produces:
  - `analyzeMajorUpgradeImpact({ repoDir, repoMap, finding, reachability, inventory, apiDiffReport }) -> { coverageGap, breakingChanges, transitiveConflicts, supplementedTestProposal, markdownPath }` in `harness/lib/impact-analyzer.mjs`
  - `generateNoFixProposal({ repoDir, repoMap, finding, reachability, failureDiagnostics }) -> { recommendedOption, options[5], jsonPath, markdownPath }` in `harness/lib/impact-analyzer.mjs`
  - `createOpenVexDocument({ author, productPurl, cveId, status, justification, impactStatement, evidenceRefs }) -> OpenVexDoc`, `validateOpenVex(doc) -> { valid, errors }` in `harness/lib/openvex.mjs`
  - `scrubPayload(obj, scrubRules)`, `captureGoldenMaster(filePath, records, scrubRules) -> { hash, count }`, `diffGoldenMaster(baselinePath, candidatePath, scrubRules) -> { matched, diffs, baselineHash, candidateHash }` in `harness/lib/golden-master.mjs`
  - `createCheckpoint(repoDir, cveId, trackedPaths) -> Checkpoint`, `rollbackCheckpoint(repoDir, checkpoint, sealedFiles) -> { restoredFiles }`, `measureBlastRadius(repoDir, { baselineSnapshot, targetSubdir, testGlobs, policy, sealedBaselineFiles }) -> { passed, nonTestFiles, netChangedLines, sealedViolations, violations }` in `harness/lib/blast-radius.mjs`
  - `writeEvidenceBundle(repoDir, cveId, payload) -> { bundleJsonPath, summaryMdPath, prDescriptionPath }`, `writeSessionSummary(repoDir, cveResults) -> summaryPath` in `harness/lib/evidence-bundler.mjs`

- [ ] **Step 1: Write failing tests for all 5 modules**

Tests must assert:
- `impact-analyzer.test.mjs`: Track D generates `COVERAGE_IMPACT_AND_TEST_PROPOSAL.md` with uncovered call sites, breaking changes (including optional `japicmp` diff input), transitive co-consumer conflicts, and concrete supplemented test cases; Track E generates `REMEDIATION_PLAN_PROPOSAL.md` + `remediation-plan.json` with all 5 banking options (inline mitigation, compensating controls, micro-seam replacement, internal/commercial backport, time-bound risk acceptance).
- `openvex.test.mjs`: generates valid OpenVEX v0.2.0 (`@context: https://openvex.dev/ns/v0.2.0`) and rejects invalid status/justification combos.
- `golden-master.test.mjs`: scrubs dynamic timestamps/UUIDs/requestIds deterministically so identical logical responses produce zero diff, while any changed fee/status/payload triggers an exact field-level diff.
- `blast-radius.test.mjs`: works in BOTH git repos and non-git temp directories (Review Focus #4), flags >5 non-test files or >150 net lines or tampered sealed baseline files, and verifies `createCheckpoint` + `rollbackCheckpoint` restores modified production/manifest files cleanly on retry exhaustion while preserving sealed baseline tests (Review Focus #5).

- [ ] **Step 2: Run tests to verify they fail**

Run: `node --test harness/tests/impact-analyzer.test.mjs harness/tests/openvex.test.mjs harness/tests/golden-master.test.mjs harness/tests/blast-radius.test.mjs`
Expected: FAIL.

- [ ] **Step 3: Implement all 5 libraries**

Implement `impact-analyzer.mjs`, `openvex.mjs`, `golden-master.mjs`, `blast-radius.mjs`, and `evidence-bundler.mjs`.

- [ ] **Step 4: Run tests to verify they pass and commit**

Run: `node --test harness/tests/impact-analyzer.test.mjs harness/tests/openvex.test.mjs harness/tests/golden-master.test.mjs harness/tests/blast-radius.test.mjs`
Expected: PASS. Commit Task 4.

---

### Task 5: Shared Policy Engine (`GR-001`–`GR-009`), Polyglot CLI (`harness/cli.mjs`), & Complete OpenCode Extension Suite (`.opencode/` + `opencode.json`)

**Files:**
- Create: `harness/lib/policy-engine.mjs`
- Create: `harness/cli.mjs`
- Create: `opencode.json`
- Create: `.opencode/package.json`
- Create: `.opencode/tsconfig.json`
- Create: `.opencode/types/opencode-plugin.d.ts`
- Create: `.opencode/plugins/foss-guardrail.ts`
- Create: `.opencode/tools/foss-state.ts`
- Create: `.opencode/tools/foss-repo-map.ts`
- Create: `.opencode/tools/foss-sca.ts`
- Create: `.opencode/tools/foss-impact.ts`
- Create: `.opencode/tools/foss-vex.ts`
- Create: `.opencode/tools/foss-golden-master.ts`
- Create: `.opencode/tools/foss-audit.ts`
- Create: `.opencode/skills/foss-remediation-workflow/SKILL.md`
- Create: `.opencode/skills/foss-triage-and-vex/SKILL.md`
- Create: `.opencode/skills/characterization-testing/SKILL.md`
- Create: `.opencode/skills/minimal-impact-remediation/SKILL.md`
- Create: `.opencode/skills/verification-and-audit-gate/SKILL.md`
- Create: `.opencode/agents/foss-orchestrator.md`
- Create: `.opencode/agents/foss-triage.md`
- Create: `.opencode/agents/foss-test-architect.md`
- Create: `.opencode/agents/foss-remediator.md`
- Create: `.opencode/agents/foss-verifier.md`
- Create: `.opencode/commands/foss-batch.md`
- Create: `.opencode/commands/foss-run.md`
- Create: `.opencode/commands/foss-triage.md`
- Create: `.opencode/commands/foss-characterize.md`
- Create: `.opencode/commands/foss-remediate.md`
- Create: `.opencode/commands/foss-verify.md`
- Test: `harness/tests/policy-engine.test.mjs`

**Interfaces:**
- Consumes: all `harness/lib/*.mjs` modules
- Produces:
  - `evaluateBeforeTool({ tool, args, cwd, resolveTargetState, eolCatalog, referenceDate }) -> { allow: boolean, ruleId?: string, reason?: string }`, `evaluateAfterTool({ tool, args, cwd, resolveTargetState }) -> { allow: boolean, warning?: string, ruleId?: string, auditEntry }` in `harness/lib/policy-engine.mjs`
  - `harness/cli.mjs` subcommands: `batch-intake`, `repo-map`, `triage`, `impact`, `characterize`, `remediate`, `verify`, `vex`, `evidence`, `status`.
  - Complete OpenCode plugin, 7 custom tools, 5 universal skills, 5 least-privilege agents, 6 `/foss-*` slash commands.

- [ ] **Step 1: Write failing tests in `harness/tests/policy-engine.test.mjs`**

Tests must assert every single guardrail rule `GR-001` through `GR-009` plus hub-mode/Windows path edge cases (Review Focus #4):
- `GR-001`: blocks editing `pom.xml` / `package.json` inside an active remediation target when active CVE is `TRIAGED`, allows editing after `BASELINE_LOCKED`, and does NOT block editing `foss-remediator/package.json` outside an active target.
- `GR-002`: blocks editing or deleting any file in `sealedBaselineFiles` during `BASELINE_LOCKED`/`REMEDIATED` (handling Windows `\` and POSIX `/` paths equivalently).
- `GR-003`: blocks `-DskipTests`, `-Dmaven.test.skip=true`, `--no-verify`, `git push --force`, `rm -rf .foss-remediator`.
- `GR-004`: blocks reading/editing `.env`, `keystore.p12`, `prod.jks`, `server.key`, `application-prod.properties` globally (even when no session is active).
- `GR-005`: blocks non-test edits once `modifiedNonTestFiles.length > policy.maxNonTestFiles`.
- `GR-007`: blocks manifest/source edits on `MAJOR_UPGRADE_DEEP_DIVE` CVE unless `impactAssessed === true` AND phase is `BASELINE_LOCKED`.
- `GR-008`: blocks manifest/source edits on `NO_FIX_REMEDIATION_PLAN` CVE unless `humanApprovedPlan === true`.
- `GR-009`: blocks manifest edits introducing an imminent-EOL target version (e.g., `<version>4.0.2</version>` for Spring Boot when EOL is `< 90` days away).

- [ ] **Step 2: Run test to verify it fails**

Run: `node --test harness/tests/policy-engine.test.mjs`
Expected: FAIL.

- [ ] **Step 3: Implement `policy-engine.mjs` and `harness/cli.mjs`**

Implement pure policy evaluator + cross-platform CLI entrypoint with ACI-compacted JSON/text output.

- [ ] **Step 4: Run policy tests and CLI smoke tests**

Run: `node --test harness/tests/policy-engine.test.mjs` and `node harness/cli.mjs --help`
Expected: PASS.

- [ ] **Step 5: Implement complete OpenCode extension suite (`opencode.json` + `.opencode/`)**

Create `opencode.json`, `.opencode/package.json`, `.opencode/tsconfig.json`, ambient plugin types, `foss-guardrail.ts` (delegating to `harness/lib/policy-engine.mjs`), all 7 custom tools (using `tool()` + `tool.schema` Zod schemas delegating to `harness/lib/*.mjs`), all 5 skills, all 5 least-privilege agents, and all 6 slash commands.

- [ ] **Step 6: Verify OpenCode structure & commit**

Validate JSON syntax of `opencode.json` and `.opencode/package.json`, verify frontmatter across all skills/agents/commands, and commit Task 5.

---

### Task 6: End-to-End Java Spring Boot Naive-MVC Reference Application & Sample CI CSV

**Files:**
- Create: `examples/sample-ci-scan-report.csv`
- Create: `examples/java-springboot-remittance/pom.xml`
- Create: `examples/java-springboot-remittance/mvnw`
- Create: `examples/java-springboot-remittance/mvnw.cmd`
- Create: `examples/java-springboot-remittance/.mvn/wrapper/maven-wrapper.properties`
- Create: `examples/java-springboot-remittance/sca-report.json`
- Create: `examples/java-springboot-remittance/golden-master-scenarios.json`
- Create: `examples/java-springboot-remittance/src/main/resources/application.properties`
- Create: `examples/java-springboot-remittance/src/main/java/com/hkbank/remittance/RemittanceApplication.java`
- Create: `examples/java-springboot-remittance/src/main/java/com/hkbank/remittance/model/FxRuleConfig.java`
- Create: `examples/java-springboot-remittance/src/main/java/com/hkbank/remittance/model/RemittanceOrder.java`
- Create: `examples/java-springboot-remittance/src/main/java/com/hkbank/remittance/repository/RemittanceRepository.java`
- Create: `examples/java-springboot-remittance/src/main/java/com/hkbank/remittance/service/FxRuleService.java`
- Create: `examples/java-springboot-remittance/src/main/java/com/hkbank/remittance/service/NotificationService.java`
- Create: `examples/java-springboot-remittance/src/main/java/com/hkbank/remittance/service/AttachmentService.java`
- Create: `examples/java-springboot-remittance/src/main/java/com/hkbank/remittance/service/LegacyRateFeedClient.java`
- Create: `examples/java-springboot-remittance/src/main/java/com/hkbank/remittance/controller/RemittanceController.java`
- Create: `examples/java-springboot-remittance/src/test/java/com/hkbank/remittance/RemittanceApplicationTests.java`
- Create: `examples/java-springboot-remittance/remediation-reference/README.md`
- Create: `examples/java-springboot-remittance/remediation-reference/expected-characterization/RemittanceGoldenMasterTest.java`
- Create: `examples/java-springboot-remittance/remediation-reference/expected-characterization/CveExploitRegressionTest.java`
- Create: `examples/java-springboot-remittance/remediation-reference/patches/FxRuleService.remediated.java`
- Create: `examples/java-springboot-remittance/remediation-reference/patches/NotificationService.remediated.java`

**Interfaces:**
- Consumes: JDK 17 + Maven Wrapper (`mvnw.cmd` / `./mvnw`)
- Produces: Runnable vulnerable Spring Boot 3.2.5 naive-MVC baseline with 5 real CVEs (Tracks A–E), realistic `examples/sample-ci-scan-report.csv`, and deterministic characterization/exploit test & surgical patch references.

- [ ] **Step 1: Create `examples/sample-ci-scan-report.csv` and Spring Boot project scaffold with Maven Wrapper**

Include all 5 CVEs (`CVE-2021-29425`, `CVE-2015-7501`, `CVE-2022-42889`, `CVE-2022-1471`, `CVE-2014-3577`) for `https://github.hkbank.internal/payments/hk-remittance-service` in `examples/sample-ci-scan-report.csv`. Use Spring Boot `3.2.5`, `application.properties`, and official Apache Maven Wrapper 3.3.2 / Maven 3.9.9.

- [ ] **Step 2: Implement naive-MVC banking application classes and minimal baseline smoke test**

Implement `RemittanceController`, `FxRuleService` (`snakeyaml:1.33` `new Yaml(new Constructor(FxRuleConfig.class))`), `NotificationService` (`commons-text:1.9` `StringSubstitutor.createInterpolator()`), `AttachmentService` (`commons-io:2.6` `FileUtils.byteCountToDisplaySize` only), `LegacyRateFeedClient` (`commons-httpclient:3.1` `HttpClient` + `GetMethod`), plus unused `commons-collections:3.2.1` in `pom.xml`, and only 1 pre-existing smoke test `RemittanceApplicationTests.contextLoads()`.

- [ ] **Step 3: Run Maven baseline smoke test to prove the vulnerable app compiles and boots cleanly on JDK 17**

Run: `.\mvnw.cmd test` inside `examples/java-springboot-remittance/`
Expected: `BUILD SUCCESS`, 1 test passed (`RemittanceApplicationTests`).

- [ ] **Step 4: Create `remediation-reference/` characterization tests, exploit PoCs, and surgical patches**

Create:
- `RemittanceGoldenMasterTest.java`: MockMvc tests exercising all 4 endpoints (`POST /api/v1/remittances/quote`, `POST /api/v1/remittances`, `GET /api/v1/remittances/{refId}`, `POST /api/v1/fx-rules/parse`) + edge cases (invalid YAML, empty template, multiple currencies) writing deterministic response captures to `.foss-remediator/golden-master/capture.json`.
- `CveExploitRegressionTest.java`:
  - `CVE-2022-1471` test: feeds `!!java.net.URL ["http://127.0.0.1:9999/evil"]` into `FxRuleService.parseRule(...)` and asserts unsafe gadget instantiation is rejected (`ConstructorException` / `YAMLException`) when `-Dfoss.verify.exploits=true`.
  - `CVE-2022-42889` test: starts an in-process offline loopback `com.sun.net.httpserver.HttpServer` canary, feeds `${url:UTF-8:http://127.0.0.1:<port>/text4shell-probe}` through `NotificationService.render(...)`, and asserts the loopback canary received **0 requests** when `-Dfoss.verify.exploits=true` (and confirms the canary *is* triggered on vulnerable `commons-text:1.9` when run in baseline demonstration mode!).
- Surgical patches (`FxRuleService.remediated.java` with `LoaderOptions` + `TagInspector` allow-list; `NotificationService.remediated.java` with map-only `StringSubstitutor`) touching minimal lines with zero MVC refactoring.

- [ ] **Step 5: Commit Task 6**

Commit `examples/sample-ci-scan-report.csv` and `examples/java-springboot-remittance/`.

---

### Task 7: End-to-End Automated Demo Runner, Workflow SOP, & Executive Documentation

**Files:**
- Create: `harness/run-java-demo.mjs`
- Create: `docs/workflow/remediation-workflow.md`
- Create: `README.md`

**Interfaces:**
- Consumes: `harness/lib/*.mjs`, `adapters/java-maven/adapter.mjs`, `examples/sample-ci-scan-report.csv`, `examples/java-springboot-remittance/`
- Produces: Single-command reproducible end-to-end verification (`npm run demo`) proving Phase 0 → Phase 5 across all 5 Tracks A–E with real JDK 17 Maven execution, plus production SOP and README.

- [ ] **Step 1: Implement `harness/run-java-demo.mjs`**

Execute the full workflow against an isolated temp copy of `examples/java-springboot-remittance/` driven by `examples/sample-ci-scan-report.csv`:
1. Phase 0: Parse `examples/sample-ci-scan-report.csv` → group 5 CVEs for the repo → checkout isolated copy via `--repo-map`.
2. Phase 1: Build cached `repo-map.json` (verify token-bounded slice `< 1,500` tokens), run `java-maven` inventory + reachability + SemVer/EOL classification for all 5 CVEs.
3. Verify Guardrail negative checks (`GR-001` blocks early `pom.xml` edit, `GR-007` blocks major upgrade before impact deep-dive, `GR-008` blocks editing on Track E `CVE-2014-3577`, `GR-009` blocks imminent-EOL Spring Boot `4.0.2`).
4. **Track A (`CVE-2021-29425`):** Generate & validate OpenVEX v0.2.0 (`not_affected` / `vulnerable_code_not_in_execute_path`) + evidence bundle (0 lines changed).
5. **Track E (`CVE-2014-3577`):** Generate 5-option `REMEDIATION_PLAN_PROPOSAL.md` + `remediation-plan.json` and stop cleanly at `PROPOSAL_READY` (0 lines changed).
6. **Track D (`CVE-2022-1471`):** Generate `COVERAGE_IMPACT_AND_TEST_PROPOSAL.md` (0% call-site test coverage detected + breaking `Constructor` delta + supplemented test plan) → transition to `IMPACT_ASSESSED`.
7. **Phase 2 (Behavior Lock):** Copy supplemented `RemittanceGoldenMasterTest.java` + `CveExploitRegressionTest.java`, execute real `mvnw test` baseline on vulnerable app, capture & seal Golden Master baseline + SHA-256 hashes (`BASELINE_LOCKED`), verify `GR-002` blocks tampering with sealed baseline tests.
8. **Phase 3 (Minimal-Impact Remediation):** Save baseline checkpoint → apply Track B (`commons-collections` removed), Track C (`commons-text` `1.9 -> 1.12.0` minor-first + safe interpolator), Track D (`snakeyaml` `1.33 -> 2.2` + surgical 4-line `LoaderOptions`/`TagInspector` fix).
9. **Phase 4 (All 5 Oracles):** Run real `mvnw test -Dfoss.verify.exploits=true`, verify 0 Golden Master diffs, verify both exploit PoCs blocked (including loopback canary = 0 hits), verify post-fix resolved inventory clears Track B/C/D CVEs, verify blast-radius within budget (≤ 5 non-test files, ≤ 150 lines) and 0 sealed baseline violations.
10. **Phase 5 (Evidence & Portfolio Output):** Generate per-CVE evidence bundles (`bundle.json`, `SUMMARY.md`, `PR_DESCRIPTION.md`), `SESSION_SUMMARY.md`, and round-trip `portfolio-report.csv` + `PORTFOLIO_SUMMARY.md`.

- [ ] **Step 2: Run full test suite AND full end-to-end Java demo**

Run:
- `npm test` (all unit & integration tests across `harness/tests/*.test.mjs`)
- `npm run demo` (full end-to-end Java Spring Boot CSV-to-evidence run with real JDK 17 + Maven!)
Expected: 100% PASS with zero warnings or failures.

- [ ] **Step 3: Write `docs/workflow/remediation-workflow.md` and `README.md`**

Document the 6-phase SOP, SemVer minor-first + ≥ 3-month EOL policy, HKMA TM-G-1/C-RAF mapping, OpenCode setup & slash commands, adding new language adapters, and running the Java Spring Boot demo.

- [ ] **Step 4: Final verification & commit**

Re-run `npm test` and `npm run demo`, verify `git status` is clean and all links/paths resolve. Commit Task 7.
