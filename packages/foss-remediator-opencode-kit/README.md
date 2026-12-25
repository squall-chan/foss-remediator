# FOSS Remediator for OpenCode

A self-contained, zero-infrastructure **OpenCode multi-agent workflow, `agentskills.io` skill, and zero-dependency Node.js CLI toolkit** for regulated, minimal-impact FOSS vulnerability remediation across 9+ programming ecosystems.

Designed for banking and enterprise engineering squads (aligned with HKMA SPM **TM-G-1** / **C-RAF**, OWASP A03, and NIST SSDF) who need to remediate CVEs in legacy, low-test, naive-MVC applications with **minimal diff blast radius, context-backed LLM tests, mandatory real native builds, and PR-ready 3-tier deliverables** — with **zero database, zero plugins, zero external npm packages, and zero files committed into target application repositories**.

---

## Executive Highlights (60-Second Leadership Summary)

> Sharing with Engineering or Security Leadership? Send them the 1-page brief: **[EXECUTIVE_HIGHLIGHTS.md](EXECUTIVE_HIGHLIGHTS.md)**.

| Pillar | What Teams Get Out of the Box |
| :--- | :--- |
| **2-Minute Zero-Infra Rollout** | Clone once and install globally or per-repo on macOS, Linux, or Windows — **zero `npm install`, zero database, zero plugins, zero files committed to app repos** (see [INSTALLATION.md](INSTALLATION.md)). |
| **Token-Efficient Computation-First CLI** | 8 built-in zero-dependency Node.js (`>= 20`) helpers (`lite-scan`, `lite-triage`, `lite-runtime`, `lite-remediate`, `lite-gate`, `lite-package`, `lite-batch`, `lite-install`) handle 1-pass multi-CVE scanning, N-level Maven parent chains, parallel multi-Nexus triage, cached polyglot runtime resolution & 0-token runtime auto-switching, cohesive Maven family pinning, 0-token Tier-1 auto-recovery (minor ladder + batch bisect), public Track D codemods, SHA-256 sealing, test auditing, `P12` mutation checks, 2-stage streaming builds (`< 2s` 403 abort + adaptive timeouts), bounded Parent-POM-first local multi-repo waves, and 3-tier + separate external-tier packaging at `0` extra LLM tokens. |
| **Minimal Impact & Real Build Proof** | Enforces `<= 5` non-test files / `<= 150` net lines per CVE (`GR-005`), multi-level Maven `<parent>` protection, mandatory real native builds with `testsExecuted >= 1` (`STOP-003`), and shell-blocked `-DskipTests` / `--no-verify` (`GR-003`). |
| **High-Confidence Tests & Safe Triage** | **Zero static templates (`GR-010v2`)** — AI synthesizes `P1`–`P12` tests from exact call sites with 6-tag developer comments; queries internal Sonatype IQ (REST → `clm-maven-plugin:evaluate` fallback) + Nexus golden source; **strict Record-Only External Fix URLs** (never auto-applied); `>= 3m` EOL horizon (`GR-009`). |
| **3-Tier + Separate External Delivery + 60s Review Brief** | Emits isolated **Tier 1 (Quick Wins)**, **Tier 2 (`T1 + D` Major)**, **Tier 3 (`T1` ONLY, excluding `T2` — No-Fix/EOL)**, plus dedicated record-only **`quick-wins-external/`** & **`track-D-external/`** bundles under `/workspace/{repoSlug}` with **table-format structured change explanations in every report & `PR_DESCRIPTION.md`**, separate build logs, verified compressed archives (no `archive.sha256` sidecar), and an independent read-only `@foss-review-summarizer` brief. |

---

## Repository Structure

```text
.
├── opencode.json                         # Default agent, instructions & shell safety denies
├── README.md                             # Project overview & quickstart
├── EXECUTIVE_HIGHLIGHTS.md               # 1-page leadership summary & rollout guide
├── INSTALLATION.md                       # macOS/Linux/Windows install, enterprise setup & uninstall
├── WORKFLOW_GUIDE.md                     # End-to-end operator handbook & CLI recipes
├── ARCHITECTURE_ALIGNMENT.md             # Complete 15-principle engineering architecture matrix
└── .opencode/
    ├── OPENCODE_INSTRUCTIONS.md          # Compact operating card loaded by OpenCode
    ├── agents/                           # 5-agent specialist roster (1 primary + 4 subagents)
    ├── commands/                         # 7 slash commands (/foss-preflight .. /foss-run)
    └── skills/foss-remediator/
        ├── SKILL.md                      # Portable agentskills.io skill definition (<= 4 KB)
        ├── references/                   # 4 methodology & governance reference guides
        └── scripts/                      # 8 zero-dependency Node.js CLI helpers + README.md
```

---

## Documentation Hub

| Guide | Audience & Purpose |
| :--- | :--- |
| **[EXECUTIVE_HIGHLIGHTS.md](EXECUTIVE_HIGHLIGHTS.md)** | 1-page senior leadership summary, 6 value pillars, operating model, and 3-step squad rollout plan. |
| **[INSTALLATION.md](INSTALLATION.md)** | Step-by-step `git clone` setup for macOS/Linux/Windows (Global vs. Project-Level), `.git/info/exclude` hygiene, `Agent.md` & air-gapped `--offline` config, 2-minute smoke checks, troubleshooting, and clean uninstall. |
| **[WORKFLOW_GUIDE.md](WORKFLOW_GUIDE.md)** | End-to-end operator handbook with Mermaid flows, CLI helper cheat sheet, multi-level Maven parent decision matrix, IQ REST→CLM fallback + Record-Only external fix flow, OODA pivot playbook, and 3-tier Git branch isolation. |
| **[ARCHITECTURE_ALIGNMENT.md](ARCHITECTURE_ALIGNMENT.md)** | Complete **15 / 15 Architecture Principle Matrix**, design scope, and pre-merge human verification checklist. |
| **[.opencode/skills/foss-remediator/scripts/README.md](.opencode/skills/foss-remediator/scripts/README.md)** | CLI flags and copy-paste recipes for `lite-scan.mjs`, `lite-triage.mjs`, `lite-runtime.mjs`, `lite-remediate.mjs`, `lite-gate.mjs`, `lite-package.mjs`, `lite-batch.mjs`, and `lite-install.mjs`. |

---

## 2-Minute Quickstart

```bash
# 1. Clone this repository
git clone https://github.com/<your-org>/foss-remediator-opencode-kit.git
cd foss-remediator-opencode-kit

# 2. Install globally once (auto-detects OpenCode v1 singular vs. v2 plural layout, zero plugins, zero files added to target repos)
node .opencode/skills/foss-remediator/scripts/lite-install.mjs --mode global --opencode-version auto
```

*(For Windows PowerShell global install, project-level pilot install with `.git/info/exclude`, and `opencode.json` setup, see [INSTALLATION.md](INSTALLATION.md).)*

### Run Inside Any Target Application Repository

Launch `opencode` in your target repository and run any slash command:
- `/foss-preflight` — Run `lite-scan.mjs`, verify build toolchain, check clean branch from `main`, inspect multi-level Maven parent/reactor flags, read `Agent.md`, and verify supply-chain defaults.
- `/foss-run` — Execute the full 6-phase workflow across all 5 specialist agents (`@foss-orchestrator`, `@foss-remediation-architect`, `@foss-test-architect`, `@foss-remediator`, `@foss-review-summarizer`).
- `/foss-triage` / `/foss-gen-tests` / `/foss-remediate` / `/foss-verify` / `/foss-review-brief` — Run any individual phase on demand.

---

## Built-In Zero-Dependency CLI Helpers

All 8 scripts live under `.opencode/skills/foss-remediator/scripts/` and require only **Node.js `>= 20`** (zero third-party dependencies):

- **`lite-scan.mjs`** — Auto-detects & parses all 9 ecosystems (Maven, Gradle, Node/npm + `package-lock.json`, Python + `pyproject.toml`, Go, .NET, Rust, Ruby, PHP), resolves N-level Maven `<parent>` chains (up to 12 levels via `<relativePath>` + local `~/.m2/repository` + `<modules>` + Spring Boot 2.x/JDK `< 17` guard), runs 1-pass multi-CVE batch scanning (`--triage-json`) with local scan cache, and extracts call-site anatomy (`enclosingMethod`, `returnBinding`, `downstreamReturnUsage`, `reachingEndpoints`, structural `blastScore`, `±12`-line snippets, `testExemplar`, and Track D failure-mode hints).
- **`lite-triage.mjs`** — Parses Sonatype IQ JSON, CSV, Trivy JSON, OSV-Scanner JSON, CycloneDX SBOM, and SARIF; backfills Maven `managed` versions into Tier 1; probes ALL internal Nexus/Artifactory registries concurrently with single-flight deduplication; enforces real `>= 90d` OSS EOL (`endoflife.date` 24h cache, `GR-009`) + 72h release-age cooldown (KEV auto-bypass); exposes `candidateVersions` for minor-ladder recovery; and strictly enforces **8-Column Record-Only External Minor/Major Versions + Clickable URLs** ONLY when latest internal versions cannot meet the advisory minimum.
- **`lite-runtime.mjs`** — Enforces 4-tier toolchain setup precedence (`USER_INSTRUCTION > REPO_CONFIG > AGENT_MD_SETUP_HINTS > HOST_DEFAULT`), caches host runtime discovery (5-min TTL) across JDK, Node.js, Python, .NET, Go, Rust, Ruby, and PHP, outputs scoped per-subprocess env overlays (zero `process.env` mutation), and recommends Principle #15 SOTA fast build flags (`GR-003`/`STOP-003` safe).
- **`lite-remediate.mjs`** — `0`-token deterministic **Tier-1 Quick-Win manifest bumper** (`pom.xml` with cohesive Maven family sibling alignment, `package.json`, `requirements.txt`, `go.mod`, `Cargo.toml`, `*.csproj`), **`--codemod`** Tier-0.5 public Track D codemods (SnakeYAML 2.x, Pydantic v2, Werkzeug 3.x, urllib3 2.x), and **`--auto-recover`** 0-token Minor-Version Compatibility Ladder + $O(\log N)$ Binary-Search Batch Bisect (`PIVOT_SPLIT_BATCH`). Hard-refuses unsealed repos (`GR-001/002`), `externalFixRecordOnly` items, and `<parent>` edits, with instant post-edit syntax rollback.
- **`lite-gate.mjs`** — Cross-platform SHA-256 `seal` / `verify-seal` (`GR-002`), `audit-tests` (`GR-010v2`, 8-ecosystem mock detection), `check-blast` (`GR-005` tracked + untracked files + corporate `<parent>` & external-only guards), sub-second `syntax-check`, automated `mutate-check` (`P12` byte-exact rollback), streaming `verify-build` (sanitized env `GR-004`, `< 2s` Nexus `403`/`401` abort, **0-token polyglot runtime auto-switch**, **2-stage `--fast-cmd` -> full `--cmd` certification**, adaptive `1.5× -> 2.0×` timeout up to `60m`, `STOP-003`), and 1-command `verify-all` (`CI-GATE-01`..`09`).
- **`lite-package.mjs`** — Exports isolated 3-tier + separate record-only **`quick-wins-external/`** and **`track-D-external/`** `/workspace/{repoSlug}` bundles with **table-format structured change explanations in every report & `PR_DESCRIPTION.md`**, `REPO_TIERED_REMEDIATION_GUIDE.md`, `manifest.sha256`, outside reports & build logs, 8-column `{repoSlug}-cve-breakdown.md`/`.csv`, Tier 3 exclusion verification, `emit-vex` (OpenVEX v0.2.0), and verified `tar.xz`/`tar.gz`/pure-Node `.tar.gz` archive cleanup (no `archive.sha256` sidecar file).
- **`lite-batch.mjs`** — Bounded local parallel multi-repo wave runner (`--concurrency 2..4`) with Parent-POM-first topological sorting (`Wave 0` shared parents -> `Wave 1+` consumers), shared cross-repo single-flight Nexus/EOL cache, and factual table-format `BATCH_REMEDIATION_SUMMARY.md` (zero database, zero daemon, zero plugins).
- **`lite-install.mjs`** — Cross-version OpenCode v1 (`agent/`/`command/`) vs. v2 (`agents/`/`commands/`) global or project installer with non-destructive `opencode.json` merging and `.git/info/exclude` setup.
