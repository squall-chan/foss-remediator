# Installation, Setup & Uninstallation Guide (Plain-English Edition)

Welcome! This guide walks you step-by-step from a fresh machine (or locked-down corporate sandbox) to your first working FOSS vulnerability scan—written in plain English with copy-paste commands.

---

## First: How the Two Parts Fit Together (30-Second Mental Model)

Think of this tool like a **car** and a **GPS guidebook**:

1. **The Proprietary Private Core Harness (`packages/cyber-core-harness/` + OpenCode/Copilot plugins)** is the **engine** (`private: true`, `UNLICENSED`). It contains the **proprietary Operational Cyber Ontology + Delta-Edge Knowledge Graph intelligence engine (`harness/core/intelligence/`)**, runs your builds, talks to your internal Sonatype IQ server, enforces safety guardrails (`GR-001`–`GR-010v2`, `STOP-003`), and stores daily results in a small SQLite database file. You keep this strictly proprietary inside your company.
2. **The Shareable External Kits (`packages/foss-remediator-skill/`, `packages/foss-remediator-opencode-kit/`, & `packages/skills/`)** are the **guidebooks** — **0 code files, 0 plugins, and 0 proprietary graph/ontology internals** (enforced automatically by `scripts/ip-boundary-check.mjs` on every `npm run build:packages`). Both work **100% standalone** when carved out and shared externally (running sequentially with native dev tools & higher LLM token usage), and `packages/foss-remediator-skill/` automatically accelerates to `0`-token Quick Wins and DAG parallelism when paired with the private Core Harness.

> **Best part:** You install this **once** on your workstation, sandbox, or CI runner. **Zero files are ever copied into your application Git repositories.**

---

## Step 1: 3-Item Quick Pre-Check (2 Minutes)

Open a terminal (PowerShell on Windows, Terminal on macOS/Linux) and check these three things:

```bash
node -v        # Needs Node.js 22 or newer (24 recommended — includes built-in SQLite with zero extra installs!)
git --version  # Needs Git 2.30 or newer
```

Also check that the normal build tool for your app works on your machine:
- **Java app:** `java -version` (JDK 17+) and `./mvnw -v` (or `mvn -v`)
- **React / Node app:** `npm -v`
- **Python app:** `python --version` (Python 3.10+)

*(Using a different language like Go, Rust, .NET, Ruby, or PHP? It works out of the box too—just make sure `go`, `cargo`, `dotnet`, `bundle`, or `composer` runs in your terminal.)*

---

## Step 2: Download & Install Once

> **CRITICAL FOR CODING AGENTS — SKIP INCOMPATIBLE PACKAGES (READ BEFORE INSTALLING!):**
> **OpenCode v1 (`v1.19.x`) CANNOT use plugins built for OpenCode v2 (`packages/opencode-foss-guardrail/`, `@opencode/plugin` `^2.5.0`)**, and **OpenCode v2 (`v2.5+`) CANNOT use OpenCode v1 plugins (`packages/opencode-v1-foss-guardrail/`, `@opencode-ai/plugin`)**.
> Always check `opencode --version` first, install **ONLY** the single matching target, and **explicitly SKIP incompatible packages**:
>
> | Active Coding Agent | Install Command / Package to Use | Incompatible Packages — **MUST SKIP** |
> | :--- | :--- | :--- |
> | **OpenCode v1.19.x** | `node scripts/install-global.mjs --target opencode-v1` (`packages/opencode-v1-foss-guardrail/`) | **SKIP `packages/opencode-foss-guardrail/` (v2 ONLY — incompatible!)**, `--target opencode-v2`, `--target all`, and `packages/vscode-copilot-foss-remediator/` |
> | **OpenCode v2.5+** | `node scripts/install-global.mjs --target opencode-v2` (`packages/opencode-foss-guardrail/`) | **SKIP `packages/opencode-v1-foss-guardrail/` (v1 ONLY — incompatible!)** and `packages/vscode-copilot-foss-remediator/` |
> | **VS Code GitHub Copilot** | `node scripts/install-global.mjs --target vscode-copilot` (`packages/vscode-copilot-foss-remediator/`) | **SKIP `packages/opencode-foss-guardrail/`** and **`packages/opencode-v1-foss-guardrail/`** |
> | **Claude Code / Cursor / Codex** | `node scripts/install-global.mjs --skill-only --agents-skills-dir ~/.agents/skills` | **SKIP all OpenCode & VS Code Copilot plugin packages** |

### Option A — Windows (PowerShell)

```powershell
# 1. Clone the repository and build the local packages
git clone https://github.com/squall-chan/foss-remediator.git
Set-Location foss-remediator
npm run build:packages

# 2. Check your OpenCode version if using OpenCode (`opencode --version`), then pick ONE matching target:
node scripts/install-global.mjs --target opencode-v1     # OpenCode v1.19.x ONLY (skips incompatible v2 plugin!)
node scripts/install-global.mjs --target opencode-v2     # OpenCode v2.5+ ONLY (skips incompatible v1 plugin!)
node scripts/install-global.mjs --target vscode-copilot  # VS Code GitHub Copilot ONLY
node scripts/install-global.mjs --target all             # OpenCode v2.5+ + VS Code Copilot (NOT for OpenCode v1!)
node scripts/install-global.mjs --target all-v1          # OpenCode v1.19.x + VS Code Copilot
```

### Option B — macOS / Linux (Bash / Zsh)

```bash
# 1. Clone the repository and build the local packages
git clone https://github.com/squall-chan/foss-remediator.git
cd foss-remediator
npm run build:packages

# 2. Check your OpenCode version if using OpenCode (`opencode --version`), then pick ONE matching target:
node scripts/install-global.mjs --target opencode-v1     # OpenCode v1.19.x ONLY (skips incompatible v2 plugin!)
node scripts/install-global.mjs --target opencode-v2     # OpenCode v2.5+ ONLY (skips incompatible v1 plugin!)
node scripts/install-global.mjs --target vscode-copilot  # VS Code GitHub Copilot ONLY
node scripts/install-global.mjs --target all             # OpenCode v2.5+ + VS Code Copilot (NOT for OpenCode v1!)
node scripts/install-global.mjs --target all-v1          # OpenCode v1.19.x + VS Code Copilot
```

### Option C — Just Verify Everything Works Locally (Optional, 15 Seconds)

```bash
npm test
```

You should see all **234+ automated tests pass** with `0` failures.

### What Gets Installed (And Where)

| Your Coding Tool | What `install-global.mjs` Sets Up Automatically |
| :--- | :--- |
| **OpenCode v2.5+** | Installs the pure-Markdown skill, guardrail plugin (`GR-001`–`GR-010v2` + `STOP-003`), 10 `foss_*` tools (including lean `foss_agent_context`), lean `.opencode/OPENCODE_INSTRUCTIONS.md`, slash commands (`/foss-run`, `/foss-preflight`, `/foss-review-brief`), and specialized agents into `~/.config/opencode/` (does **not** overwrite your API keys or models). |
| **OpenCode v1.19.x** | Installs the native v1 plugin into `~/.config/opencode/` (single transport by default to avoid duplicate 18-tool schema bloat; pass `--use-mcp` only if you explicitly want local stdio MCP registered too). |
| **VS Code GitHub Copilot** | Installs Copilot Skill, `PreToolUse`/`PostToolUse`/`Stop` guardrail hooks, all **5 synced agents** (`foss-orchestrator`, `foss-remediation-architect`, `foss-test-architect`, `foss-remediator`, `foss-review-summarizer`), prompts into `~/.copilot/`, and registers the local MCP server with `FOSS_WORKSPACE_DIR: "${workspaceFolder}"` in VS Code `mcp.json`. |
| **Claude Code / Cursor / Codex / CI** | Run `node scripts/install-global.mjs --skill-only --agents-skills-dir ~/.agents/skills` for the dual-mode pure-Markdown skill (works standalone with native dev tools, or accelerated via `packages/cyber-core-harness/cli.mjs`). |
| **External Standalone OpenCode Multi-Agent Kit (Zero Harness)** | Copy `packages/foss-remediator-opencode-kit/` (`opencode.json` + `.opencode/`) directly into any repo or `~/.config/opencode/` — includes all 5 standalone agents, 7 slash commands, synced dual-mode skill, and shell safety denies with zero harness code or plugins (see `packages/foss-remediator-opencode-kit/README.md`). |

*(Tip: Want to test in an isolated folder without touching your normal OpenCode config? Add `--config-home /tmp/opencode-test` or `--config-home D:\dev-cache\opencode-test`. Note: `scripts/install-to-target.mjs` installs ONLY non-proprietary workspace configs and NEVER copies `harness/core/intelligence/` into target application repos.)*

### Optional v5.2 / v6.0 Runtime Tuning Environment Variables

| Env Var | Default | Purpose |
| :--- | :--- | :--- |
| `FOSS_LLM_TIER1_MODEL` | `tier1-fast` | Fast model for Golden-Master diff triage, review briefs, CVE symbol extraction, changelog distillation, Confluence prose & governance briefs |
| `FOSS_LLM_TIER2_MODEL` | `tier2-balanced` | Balanced coding model for Pass-1 test synthesis, Meta `JiTTest` catching tests, Layer 3.5 reachability, Track E blueprints & Pass-1 OODA/build recovery |
| `FOSS_LLM_TIER3_MODEL` | `tier3-frontier` | Frontier reasoning model used only on Escalate-on-Failure (`Pass >= 2`, Policy Fence rejection), novel BOM conflicts, Tier-2 Watchdog & Codemod Distillation |
| `FOSS_MCP_MAX_BYTES` | `24576` (24 KB) | Pointer-over-Payload spill threshold in `mcp-server.mjs` (oversized JSON spills to `.foss-remediator/tool-spill/` while preserving scalar header fields) |
| `FOSS_MCP_DEFERRED_TOOLS` | `0` (off) | Set to `1` to enable MCP 2025–2026 Deferred Tool Loading (`tools/list` exposes `<= 3` entry tools including `foss_tool_search`, cutting upfront schema context by ~80%) |
| `FOSS_WORKSPACE_OUTPUT_ROOT` | `/workspace` (Linux) / `./workspace` (Win) | Base root folder where 3-tier PR-ready `/workspace/{repoSlug}` packages & extreme compressed archives are written |
| `FOSS_BUILD_TIMEOUT_MS` | `1200000` (Java/Rust) / `900000` (others) | Generous default build/test timeout (15–20 min) with live stdout/stderr activity extension up to `FOSS_MAX_BUILD_TIMEOUT_MS` (`3600000` = 60 min) |
| `FOSS_APP_TIMEOUT_MS` | `1800000` (30 min) | Generous per-application portfolio execution deadline aligned with dynamic timeout pivots |
| `FOSS_RESERVE_RATIO` | `0.10` (10%) | CPU/RAM reserve headroom ratio for eager adaptive concurrency (`--reserve-ratio`) |

*(Security Defaults in v6.0: Untrusted target repo builds automatically run with sanitized subprocess environments stripping VCS/LLM/cloud/IQ secrets, `npm install` lockfile syncs pass `--ignore-scripts` by default, and Nexus version selection enforces a 72-hour release-age cooldown with automatic CISA KEV bypass.)*

### Optional High-Speed Build & Host I/O Tuning (Principle #15 — All 9 Toolchains)

To achieve **3×–15× faster builds** across workstations, Hyper-V VMs, and CI runners without weakening `GR-003` or `STOP-003` (see [`docs/research/2026-12-24-sota-polyglot-toolchain-build-optimization.md`](research/2026-12-24-sota-polyglot-toolchain-build-optimization.md)):

| Host / Ecosystem | Recommended High-Speed Setup |
| :--- | :--- |
| **Windows 11 / Self-Hosted Runners** | Place `FOSS_SCRATCH_DIR` and package caches (`.m2`, `PNPM_STORE_PATH`, `UV_CACHE_DIR`, `GOCACHE`, `NUGET_PACKAGES`, `CARGO_HOME`) on a **Windows Dev Drive (ReFS + Defender Performance Mode)** for 25–40% faster clone/install/build I/O. |
| **Hyper-V VMs / WSL2 / Docker** | Keep `--work-root` / `FOSS_SCRATCH_DIR` on VM-local `OverlayFS`/`ext4`/`xfs` (`/var/tmp`, auto-detected by `runtime-context.mjs`) instead of slow host mounts (`9p`/`drvfs`/`cifs`/`virtiofs`); use a persistent Git bare mirror pool (`--mirror-dir`). |
| **Java / Maven & Gradle** | Install **`mvnd`** (`FOSS_USE_MVND=auto`) and set `MAVEN_OPTS="-XX:+TieredCompilation -XX:TieredStopAtLevel=1"` for short Maven driver runs; enable Gradle `--configuration-cache --build-cache --parallel --watch-fs` and cache `~/.gradle/{caches,wrapper}`. |
| **Node / TS & Python** | Export `NODE_COMPILE_CACHE` + `PNPM_STORE_PATH` (`pnpm --frozen-lockfile --prefer-offline --ignore-scripts`); install **`uv`** (`UV_CACHE_DIR`, 10–100× over `pip`) and **`pytest-xdist`** (`-n <budget> --dist=worksteal`). |
| **Go, Rust, .NET, Ruby, PHP** | Persist `GOCACHE`/`GOMODCACHE` (Go 1.25+ auto-tracks cgroups); install **`sccache`** (`RUSTC_WRAPPER=sccache` + `CARGO_INCREMENTAL=0`), **`mold`/`lld`**, and **`cargo-nextest`** for Rust; set `DOTNET_CLI_TELEMETRY_OPTOUT=1` + `NUGET_PACKAGES` (.NET 9/10 MTP); enable `RUBY_YJIT_ENABLE=1` + `Bootsnap` (Ruby) and `ParaTest` + OPcache CLI (PHP). |

---

## Step 3: Save Your SQLite Database Outside the Sandbox (Important!)

### Why does this matter?

If you run OpenCode inside a **sandbox, ephemeral VM, or Docker container**, files written inside the container's workspace disappear when the sandbox restarts.

To keep your **daily vulnerability history, trends, and day-over-day diffs** permanently, mount an **external persistent folder** from your host machine (or shared storage) into the sandbox and tell the tool to put its SQLite database file there.

### How to Configure the SQLite File Location (Pick Any One)

The tool checks these settings in order from highest to lowest priority:

| Priority | Setting | Example | When to Use It |
| :---: | :--- | :--- | :--- |
| **1 (Highest)** | `--db-path <path>` CLI flag | `--db-path /mnt/cyber-data/foss-ledger.sqlite` | Override for one specific command |
| **2** | `FOSS_LEDGER_DB_PATH` (or `CYBER_LEDGER_DB_PATH`) env var | `FOSS_LEDGER_DB_PATH=/mnt/cyber-data/foss-ledger.sqlite` | **Easiest for sandboxes & Docker** — set once and every CLI/MCP command uses it automatically |
| **3** | `--data-dir <folder>` (or `FOSS_DATA_DIR` / `CYBER_DATA_DIR`) | `--data-dir /mnt/cyber-data` | Stores both snapshots and `foss-ledger.sqlite` together in one mounted folder |
| **4 (Default)** | *(None set)* | `.foss-remediator/cyber-ledger/foss-ledger.sqlite` | Local laptop testing only (not recommended for ephemeral sandboxes) |

*(Good to know: If you pass a folder path to `--db-path` or `FOSS_LEDGER_DB_PATH` instead of a `.sqlite` file name, the tool automatically creates `foss-ledger.sqlite` inside that folder for you!)*

### Copy-Paste Sandbox & Mount Examples

**Example 1 — Docker / Linux Sandbox Container (Mount External Host Folder):**

```bash
# Mount host folder /srv/bank-cyber-data into the sandbox at /mnt/cyber-data
docker run --rm -it \
  -v /srv/bank-cyber-data:/mnt/cyber-data \
  -e FOSS_LEDGER_DB_PATH=/mnt/cyber-data/foss-ledger.sqlite \
  -e FOSS_DATA_DIR=/mnt/cyber-data \
  -e SONATYPE_IQ_USER=ci-scanner \
  -e SONATYPE_IQ_PASSWORD="YOUR_SECRET_FROM_VAULT" \
  your-opencode-sandbox-image
```

Now every `daily-run`, `query`, and MCP `foss_query` call inside the sandbox automatically reads and writes `/mnt/cyber-data/foss-ledger.sqlite`—surviving every sandbox restart!

**Example 2 — Windows PowerShell (Persistent Shared Drive / Mounted Folder):**

```powershell
# Point SQLite DB + daily snapshots to a persistent external folder outside your workspace
$env:FOSS_LEDGER_DB_PATH = 'D:\cyber-persistent-data\foss-ledger.sqlite'
$env:FOSS_DATA_DIR       = 'D:\cyber-persistent-data'
```

**Example 3 — Separate SQLite Location vs. Snapshot Folder:**

```bash
# Put the live SQLite database on a fast mounted volume, and daily JSON/Markdown reports in another folder
node packages/cyber-core-harness/cli.mjs daily-run \
  --catalog org-repos.csv \
  --db-path /mnt/fast-volume/org-foss-ledger.sqlite \
  --data-dir /mnt/shared-reports/cyber-snapshots
```

### Co-Located Ontology Storage (Persisted Automatically Next to SQLite!)

Your bank's certified ontology rules (HKMA SLAs, approved replacement libraries, corporate Parent BOMs, and Confluence drift state) are stored **right next to your SQLite database file** in `<dirname(dbPath)>/ontology/` (overridable via `--ontology-dir` or `CYBER_ONTOLOGY_DIR`):

```text
/mnt/cyber-data/                     # ONE mounted folder keeps EVERYTHING safe across sandbox restarts!
├── foss-ledger.sqlite               # SQLite WAL database (snapshots + ontology + knowledge graph + FTS5)
├── ontology/
│   ├── ontology-certified.json      # Active certified rules (auto-hydrated if DB is ever rebuilt!)
│   ├── ontology-bootstrap-draft.json # Latest draft pulled from Confluence MCP
│   ├── ONTOLOGY_BOOTSTRAP_REVIEW.md  # 1-page review checklist with Confluence citations
│   ├── drift-status.json            # Last Confluence page-version drift check
│   └── history/                     # Immutable timestamped backups of prior certified versions
├── snapshots/YYYY-MM-DD/            # Immutable daily JSON/NDJSON/Markdown snapshots
└── latest/                          # Latest pointers for dashboards and BI
```

---

## Step 4: Connect Your Internal Sonatype IQ Server (`Agent.md`)

### How Internal Sonatype IQ Triage Works (No Outbound Internet Needed!)

You do **not** need to export CVE spreadsheets manually, and you do **not** need outbound internet access for normal bank runs:

1. During each repo's build, the tool runs your internal **Sonatype IQ** scanner (automatically picking `clm-maven-plugin` for Java Maven or `nexus-iq-cli` for React/Node, Python, Go, .NET, Gradle, etc.).
2. To decide the safest fix version, the tool **triages inside your internal Sonatype IQ Server first** (reading embedded IQ remediation guidance and querying your internal IQ Component Remediation API v2 -> marked `INTERNAL_SONATYPE_IQ_VERIFIED`, making **zero external internet calls**).
3. Only if your internal IQ server is unreachable for **10 seconds** or has no fix version for a specific CVE does it gracefully fall back to external reliable sources (OSV.dev / NVD / KEV / EPSS) or your local offline catalog.

### Step 4.1 — Put Your Internal IQ Server URL in `Agent.md`

Create (or edit) `Agent.md` at the root of your application repo—or once in an org-wide `Agent.md` file:

```markdown
# Engineering & Security Context

- **Region:** HK
- **Regulatory Packs:** GLOBAL-CORE, HK-HKMA, PCI-DSS-4
- **Sonatype IQ Server:** https://iq.yourbank.internal:8070/nexus-iq
- **Sonatype IQ Stage:** build
- **Confluence Ontology Spaces:** HKSEC, SDLC
- **Confluence SDLC:** https://confluence.yourbank.internal/pages/viewpage.action?pageId=10101
- **Confluence Approved Libraries:** https://confluence.yourbank.internal/pages/viewpage.action?pageId=10202
- **Jira Security Project:** HKSEC
```

> **SECURITY RULE (`GR-004`) — READ THIS CAREFULLY:**
> - **DO** put your Sonatype IQ **URL** in `Agent.md` (no URL is hardcoded anywhere in this tool).
> - **NEVER** put passwords, API tokens, or secrets in `Agent.md` or Git! The tool automatically scans `Agent.md` and raises a `GR-004` security warning if it spots a hardcoded credential.

### Step 4.2 — Put Your Credentials in Environment Variables Only

**Windows PowerShell:**

```powershell
$env:SONATYPE_IQ_USER     = 'your-service-account'
$env:SONATYPE_IQ_PASSWORD = 'your-secret-password'
# Or token auth instead of username/password:
# $env:SONATYPE_IQ_TOKEN  = 'your-iq-api-token'
```

**macOS / Linux:**

```bash
export SONATYPE_IQ_USER="your-service-account"
export SONATYPE_IQ_PASSWORD="your-secret-password"
# Or token auth:
# export SONATYPE_IQ_TOKEN="your-iq-api-token"
```

*(Optional: If you also want to override the IQ URL from the command line instead of `Agent.md`, pass `--iq-url https://iq.yourbank.internal:8070/nexus-iq` or set `SONATYPE_IQ_URL`.)*

---

## Step 5: Run Your First Daily Org Scan & Query Results (3 Commands)

### 5.1 — Create a Tiny Repo List (`org-repos.csv`)

Notice there are **zero CVE columns**—just your Git repo URL and Sonatype IQ `application_id` (plus optional `branch`, `subpath` for monorepos, `org_unit`, `owner_team`):

```csv
git_repo_url,application_id,branch,subpath,org_unit,owner_team
https://git.yourbank.internal/payments/remittance-svc.git,hk-remit-java,main,,Payments,FPS-Squad
https://git.yourbank.internal/channels/remittance-portal.git,hk-portal-react,main,,Channels,Web-Squad
https://git.yourbank.internal/treasury/fx-monorepo.git,hk-fx-pricer,main,services/pricer,Treasury,FX-Squad
```

### 5.2 — Run the Daily Scan (Command 1)

```bash
node packages/cyber-core-harness/cli.mjs daily-run \
  --catalog org-repos.csv \
  --db-path /mnt/cyber-data/foss-ledger.sqlite \
  --data-dir /mnt/cyber-data \
  --post-scan-iq \
  --notify-webhook https://open.feishu.cn/open-apis/bot/v2/hook/your-bot-id \
  --no-heartbeat \
  --prune-workspaces
```

> **No Polling Needed — Push Notifications & Permanent Per-Repo Evidence Bundles:**
> - **Automatic Push Notifications (`--notify-webhook` / `FOSS_NOTIFY_WEBHOOK_URL`):** Auto-detects **Slack**, **Microsoft Teams**, **Feishu/Lark**, or generic **JSON** webhooks and pings you automatically on `RUN_START`, `25%`/`50%`/`75%` milestones, `APP_FAILED`, and `RUN_COMPLETE`—so you never need to keep polling mid-run!
> - **Completion Sentinel:** When the entire run finishes (including post-scans, SQLite commits, and evidence export), `/mnt/cyber-data/latest/RUN_COMPLETE.json` and `/mnt/cyber-data/latest/run-status.json` are written atomically.
> - **Per-Git-Repo Permanent Evidence Bundles:** Even with `--prune-workspaces`, every Git repository's complete evidence package (`HUMAN_REVIEW_REPORT.md`, `REPO_REVIEW_REPORT.md`, `repo-evidence-package.json`, `manifest.sha256`, `DEEP_DIVE.md`, `build-logs/`, generated tests) is permanently exported to `/mnt/cyber-data/snapshots/<date>/evidence-bundles/<repoSlug>/` (and `/mnt/cyber-data/latest/evidence-bundles/<repoSlug>/`) and indexed in SQLite (`cli.mjs query repo-bundles --db-path /mnt/cyber-data/foss-ledger.sqlite`).
> - **Junior-Friendly Plain-English Reports:** Every `HUMAN_REVIEW_REPORT.md` opens with a 3-step **Plain-English Action Plan** + **Quick Glossary**, and every `DEEP_DIVE.md` opens with a 5-question **Plain-English Walkthrough** (*What is wrong?*, *Does this affect our code?*, *What did the tool do?*, *Could this break our app?*, *Your exact 1-2-3 next steps*).
> - **Crash Recovery, Failure-Pattern Retries, Durable Workflows, DLQ & OpenCode v1.19.x Auto Wake-Up:** Transient failures dynamically adapt by pattern (ultra-fast jitter on `LOCK_CONTENTION`, `Retry-After` on `429`, 50% concurrency cut on `OOM`, `1.5x` extended deadline on timeout, `0`-retry fast-fail on poison pills) protected by a sliding-window Retry Budget. Failed/poison-pill repos quarantine into SQLite's **Dead Letter Queue** (`cli.mjs dlq list` / `cli.mjs dlq redrive`), steps checkpoint durably (`cli.mjs workflow status`), and **OpenCode v1.19.x** sessions automatically wake up via the plugin's doorbell watcher + `client.session.promptAsync` (or `cli.mjs wakeup watch --opencode-url http://127.0.0.1:4096`) with zero polling!

### 5.3 — View Per-Application Vulnerability Breakdown & Sonatype IQ Report Links (Command 2)

```bash
# Structured JSON breakdown per application (severity, track, status, reachability, packages, and persisted Sonatype IQ report URLs)
node packages/cyber-core-harness/cli.mjs query app-breakdown \
  --db-path /mnt/cyber-data/foss-ledger.sqlite

# Human-readable Markdown breakdown table (optionally filtered to one app or open HIGH+ CVEs)
node packages/cyber-core-harness/cli.mjs query app-breakdown \
  --app-id hk-remit-java \
  --only-open \
  --format markdown \
  --db-path /mnt/cyber-data/foss-ledger.sqlite
```

*(You can also run raw SQL directly against the built-in SQLite views: `SELECT application_id, iq_report_url, post_iq_report_url, open_critical, open_high, open_medium, open_low, track_minor_upgrade, track_major_upgrade, track_no_fix FROM v_latest_app_vulnerability_breakdown;` or `SELECT * FROM v_latest_app_findings WHERE application_id = 'hk-remit-java';`.)*

### 5.4 — Compare Today vs. Yesterday (Command 3)

```bash
node packages/cyber-core-harness/cli.mjs query daily-diff \
  --db-path /mnt/cyber-data/foss-ledger.sqlite
```

This shows what is **newly disclosed** (`NEW_DISCLOSURE`), **introduced by a new commit** (`NEW_DEPENDENCY_COMMIT`), **fixed** (`RESOLVED`), **escalated** (`SEVERITY_OR_KEV_ESCALATED`), or **regressed in build** (`BUILD_REGRESSED`).

Other handy queries:
- **Raw latest app snapshots:** `node packages/cyber-core-harness/cli.mjs query latest-by-app --db-path /mnt/cyber-data/foss-ledger.sqlite`
- **30-day trend:** `node packages/cyber-core-harness/cli.mjs query trend --days 30 --db-path /mnt/cyber-data/foss-ledger.sqlite`
- **Find every app affected by one CVE:** `node packages/cyber-core-harness/cli.mjs query search-cve --cve CVE-2022-1471 --db-path /mnt/cyber-data/foss-ledger.sqlite`
- **Rank Parent BOMs by CVEs cleared:** `node packages/cyber-core-harness/cli.mjs query bom-leverage --db-path /mnt/cyber-data/foss-ledger.sqlite`
- **Find cross-skill toxic combinations (CVE + leaked secret):** `node packages/cyber-core-harness/cli.mjs query toxic-combos --db-path /mnt/cyber-data/foss-ledger.sqlite`
- **Check HKMA (or global EU-DORA / PCI-DSS-4 / MAS-TRM) compliance posture:** `node packages/cyber-core-harness/cli.mjs query regulatory-posture --jurisdiction HK-HKMA --db-path /mnt/cyber-data/foss-ledger.sqlite`
- **Search approved replacements & playbooks (built-in FTS5):** `node packages/cyber-core-harness/cli.mjs query search-knowledge --q "logback-classic" --db-path /mnt/cyber-data/foss-ledger.sqlite`
- **Pick the safest Canary app before Tier-1 rollout:** `node packages/cyber-core-harness/cli.mjs query canary-plan --db-path /mnt/cyber-data/foss-ledger.sqlite`
- **Find exposed Tier-1 HTTP endpoints for a CVE (zero repo cloning):** `node packages/cyber-core-harness/cli.mjs query endpoint-exposure --cve CVE-2022-1471 --db-path /mnt/cyber-data/foss-ledger.sqlite`
- **Simulate a Parent BOM / library upgrade before editing code:** `node packages/cyber-core-harness/cli.mjs query simulate-upgrade --pkg hk-parent-bom --to 2.5.0 --db-path /mnt/cyber-data/foss-ledger.sqlite`

### 5.4B — Auto-Bootstrap Your Bank's FOSS / Cyber / SDLC Ontology via Internal Confluence MCP (3 Minutes)

Instead of writing policy JSON by hand, let the tool read **only** your whitelisted FOSS, Cyber, and SDLC Confluence pages (blocking HR, Payroll, M&A, and Customer PII pages automatically) and save the ontology right alongside your mounted SQLite DB:

```bash
# 1. Pull rules from whitelisted Confluence spaces/pages via your internal Confluence MCP server
node packages/cyber-core-harness/cli.mjs ontology bootstrap \
  --agent-md Agent.md \
  --confluence-mcp-cmd "npx -y @atlassian/confluence-mcp" \
  --db-path /mnt/cyber-data/foss-ledger.sqlite

# 2. Review the 1-page citation table saved at /mnt/cyber-data/ontology/ONTOLOGY_BOOTSTRAP_REVIEW.md
# 3. Certify it into /mnt/cyber-data/ontology/ontology-certified.json + SQLite
node packages/cyber-core-harness/cli.mjs ontology certify \
  --db-path /mnt/cyber-data/foss-ledger.sqlite

# 4. Anytime later: check if any whitelisted Confluence policy page changed version (0 LLM tokens!)
node packages/cyber-core-harness/cli.mjs ontology check-drift \
  --confluence-mcp-cmd "npx -y @atlassian/confluence-mcp" \
  --db-path /mnt/cyber-data/foss-ledger.sqlite
```

*(Inside OpenCode, you can simply run `/foss-bootstrap-ontology` to do the same flow interactively! For complete `Agent.md` templates, supported MCP tool names, Confluence table formats, air-gapped `--confluence-map` mode, scope firewall rules, and troubleshooting, see **[docs/ONTOLOGY_CONFLUENCE_BOOTSTRAP.md](ONTOLOGY_CONFLUENCE_BOOTSTRAP.md)**.)*

### 5.5 — Let Another App or AI Agent Query the Data Safely (Read-Only)

Other dashboards, portals, or AI agents can read the exact same mounted SQLite database **while daily scans are running** (SQLite WAL mode allows concurrent readers with zero locking errors):

- **Read-Only MCP Server (for other AI agents):** Start `packages/cyber-core-harness/mcp-server.mjs` with `FOSS_MCP_ROLE=reader` (internal full query) or `FOSS_MCP_ROLE=thin-reader` / `CYBER_CORE_EXPOSURE=thin-skill` (external thin-skill mode — exposes `app-breakdown`, `latest-by-app`, `daily-diff`, `trend`, `search-cve`, `repo-bundles` while hiding and blocking all proprietary Graph/Ontology actions) and `FOSS_LEDGER_DB_PATH=/mnt/cyber-data/foss-ledger.sqlite`. The other agent sees **only** the read-only `foss_query` tool and can never edit code or trigger builds.
- **Static Files (for BI / Splunk / DuckDB / web portals):** Read `/mnt/cyber-data/latest/snapshot.json`, `/mnt/cyber-data/latest/daily-diff.json`, or `/mnt/cyber-data/snapshots/YYYY-MM-DD/findings.ndjson`.

---

## Step 6: Corporate Proxy, Root CA & Private Nexus Setup (Restricted Environments)

If your company uses a TLS proxy or private Nexus/Artifactory mirror, configure your runtime **before** running scans so builds can download approved libraries smoothly:

| Ecosystem | Corporate CA / Proxy Env Vars | Internal Mirror Config |
| :--- | :--- | :--- |
| **Java (Maven)** | Import corporate Root CA into JDK `cacerts` | `~/.m2/settings.xml` (`<mirrors>`, `<proxies>`) |
| **Node / React (npm)** | `NODE_EXTRA_CA_CERTS=/path/to/corp-ca.pem`, `HTTPS_PROXY` | `.npmrc` (`registry=https://nexus.internal/repository/npm-group/`) |
| **Python (pip)** | `PIP_CERT=/path/to/corp-ca.pem`, `REQUESTS_CA_BUNDLE=...`, `HTTPS_PROXY` | `pip.conf` / `pip.ini` (`index-url = https://nexus.internal/repository/pypi/simple`) |
| **Go / .NET** | `SSL_CERT_FILE=/path/to/corp-ca.pem` | `GOPROXY=https://nexus.internal/repository/go-group/`, `NuGet.Config` |

**Run the built-in Pre-Flight Check anytime to verify a repo is ready:**

```bash
# CLI
node packages/cyber-core-harness/cli.mjs preflight --target /path/to/your-app-repo

# Or inside OpenCode / VS Code Copilot
/foss-preflight
```

It checks your runtimes, lockfiles, and caches and writes a plain checklist to `.foss-remediator/ENV_PREPARATION_GUIDE.md`.

*(Have multiple internal Nexus instances? Pass `--nexus-urls https://nexus-hk.internal,https://nexus-uk.internal` or set `NEXUS_URLS`. Running inside a 100% air-gapped zero-network sandbox? Run `cli.mjs prefetch-intel --csv inventory.csv --out-dir .foss-intel` outside the sandbox, mount `.foss-intel`, and add `--intel-dir .foss-intel --offline`.)*

---

## Step 7: Optional Extras (When You Need Them Later)

### 1. Run Other Cyber Skills on the Exact Same Core Harness

Because the engine and skills are strictly separated, you can equip other pure-Markdown cyber skills (like `secret-hygiene`, which scans repos for leaked AWS keys, private keys, and tokens) into the **same mounted SQLite database**:

```bash
# List all discovered pure-Markdown skills and available cyber tasks
node packages/cyber-core-harness/cli.mjs skills

# Run the secret-hygiene skill on the same org catalog and mounted SQLite database
node packages/cyber-core-harness/cli.mjs daily-run \
  --task secret-hygiene \
  --catalog org-repos.csv \
  --db-path /mnt/cyber-data/foss-ledger.sqlite
```

### 2. Support a Brand-New Language Without Writing Code

Nine languages (`java-maven`, `java-gradle`, `node-npm`, `python-pip`, `go-mod`, `rust-cargo`, `dotnet-nuget`, `ruby-bundler`, `php-composer`) work out of the box via [`adapters/registry.json`](../adapters/registry.json).

For any other language (e.g., Elixir, Scala, Swift), drop a short JSON file at `<target-repo>/.foss-remediator/ecosystem.json`:

```json
{
  "id": "elixir-mix",
  "displayName": "Elixir (Mix)",
  "manifests": ["mix.exs"],
  "manifestParser": "regex-generic",
  "dependencyLineRegex": "\\{:([a-z0-9_]+),\\s*\"([^\"]+)\"\\}",
  "purlType": "hex",
  "extensions": [".ex", ".exs"],
  "commentStyle": "hash",
  "importRegexes": ["^\\s*(?:alias|import|use)\\s+([A-Za-z0-9_.]+)"],
  "endpointRegexes": ["^\\s*(get|post|put|delete)\\s+\"([^\"]+)\""],
  "testPatterns": ["_test\\.exs$"],
  "commands": {
    "test": "mix test",
    "build": "mix compile --warnings-as-errors"
  }
}
```

### 3. Single-App Interactive Mode in OpenCode / VS Code Copilot

Open any clean application repository in OpenCode or VS Code Copilot and type:
- `/foss-preflight` — Check environment readiness
- `/foss-run .` — Run full minimal-impact remediation on the current repo
- `/foss-review-brief` — Generate a 60-second independent read-only review summary

---

## Step 8: Plain-English Troubleshooting ("If You See X, Do Y")

| Problem You See | Simple Fix |
| :--- | :--- |
| **`Cannot find module 'node:sqlite'`** | Your Node.js is older than v22. Upgrade to **Node.js 22+ (24 recommended)** and run `node -v` to confirm. |
| **My daily history disappeared after restarting the OpenCode sandbox** | Your SQLite file was written inside the temporary container. Mount an external folder (`-v /host/data:/mnt/cyber-data`) and set `FOSS_LEDGER_DB_PATH=/mnt/cyber-data/foss-ledger.sqlite`. |
| **Sonatype IQ timed out or returned `401 Unauthorized`** | Check that `Agent.md` has the right IQ Server URL (including any `/nexus-iq` path) and that `SONATYPE_IQ_USER` + `SONATYPE_IQ_PASSWORD` (or `SONATYPE_IQ_TOKEN`) are exported in your environment (not inside `Agent.md`). Note: after 10 seconds, the tool safely falls back so your run never hangs. |
| **Internal Nexus returned `403` (library quarantined)** | Do not worry—the tool never stops midway. It automatically searches your internal Sonatype IQ + Nexus for the best non-quarantined minor version, applies safe quick wins, and documents the quarantine clearly in `HUMAN_REVIEW_REPORT.md`. |
| **Windows PowerShell splits Maven `-D` flags** | Wrap dotted Maven flags in quotes, e.g. `".\mvnw.cmd -B clean test \"-Dfoss.verify.exploits=true\""`. |
| **Windows PowerShell headless OpenCode waits forever on input** | Pipe an empty string into `opencode`: `"" \| opencode --standalone run --auto -m <provider/model> "<prompt>"`. |
| **Want a clean reset on a single test repo?** | Delete `<target-repo>/.foss-remediator/`. Your Git history and app code stay untouched. |

---

## Step 9: Uninstallation Guide (Clean Removal)

Because this tool installs **globally once** and never modifies your application Git repositories, uninstalling is quick and leaves your models, API keys, and app code untouched.

### A. Uninstall from OpenCode v2.5+

*(Shortcut: if you installed into an isolated `--config-home` test folder, simply delete that folder and you are done!)*

**Windows (PowerShell):**

```powershell
$oc = if ($env:XDG_CONFIG_HOME) { Join-Path $env:XDG_CONFIG_HOME 'opencode' } else { Join-Path $HOME '.config\opencode' }

Remove-Item -Recurse -Force -ErrorAction SilentlyContinue `
  (Join-Path $oc 'skills\foss-remediator'), `
  (Join-Path $oc 'skills\secret-hygiene-skill'), `
  (Join-Path $oc 'cyber-core-harness'), `
  (Join-Path $oc 'extensions\opencode-foss-guardrail'), `
  (Join-Path $oc 'plugins\foss-guardrail.ts')

Remove-Item -Force -ErrorAction SilentlyContinue `
  (Join-Path $oc 'commands\foss-*.md'), `
  (Join-Path $oc 'agents\foss-*.md')
```

**macOS / Linux (Bash / Zsh):**

```bash
OC="${XDG_CONFIG_HOME:-$HOME/.config}/opencode"

rm -rf \
  "$OC/skills/foss-remediator" \
  "$OC/skills/secret-hygiene-skill" \
  "$OC/cyber-core-harness" \
  "$OC/extensions/opencode-foss-guardrail" \
  "$OC/plugins/foss-guardrail.ts"

rm -f "$OC"/commands/foss-*.md "$OC"/agents/foss-*.md
```

- **Optional config cleanup:** Open `<opencode>/opencode.json` and (if desired) remove the 4 `deny` rules added under `"permissions"` (`* -DskipTests*`, `* -Dmaven.test.skip*`, `* --no-verify*`, `*git push --force*`). Do **not** delete your model/provider settings.

### B. Uninstall from OpenCode v1.19.x

**Windows (PowerShell):**

```powershell
$oc = if ($env:XDG_CONFIG_HOME) { Join-Path $env:XDG_CONFIG_HOME 'opencode' } else { Join-Path $HOME '.config\opencode' }

Remove-Item -Recurse -Force -ErrorAction SilentlyContinue `
  (Join-Path $oc 'skills\foss-remediator'), `
  (Join-Path $oc 'skills\secret-hygiene-skill'), `
  (Join-Path $oc 'cyber-core-harness'), `
  (Join-Path $oc 'extensions\opencode-v1-foss-guardrail'), `
  (Join-Path $oc 'plugin\foss-guardrail.ts')

Remove-Item -Force -ErrorAction SilentlyContinue `
  (Join-Path $oc 'command\foss-*.md'), `
  (Join-Path $oc 'agent\foss-*.md')
```

**macOS / Linux (Bash / Zsh):**

```bash
OC="${XDG_CONFIG_HOME:-$HOME/.config}/opencode"

rm -rf \
  "$OC/skills/foss-remediator" \
  "$OC/skills/secret-hygiene-skill" \
  "$OC/cyber-core-harness" \
  "$OC/extensions/opencode-v1-foss-guardrail" \
  "$OC/plugin/foss-guardrail.ts"

rm -f "$OC"/command/foss-*.md "$OC"/agent/foss-*.md
```

- **Config cleanup:** Open `<opencode>/opencode.json`, remove the `file:///.../plugin/foss-guardrail.ts` entry from `"plugin": [...]`, and remove the `"foss-remediator"` entry under `"mcp": { ... }`.

### C. Uninstall from VS Code GitHub Copilot

**Global User Install — Windows (PowerShell):**

```powershell
$cp = Join-Path $HOME '.copilot'

Remove-Item -Recurse -Force -ErrorAction SilentlyContinue `
  (Join-Path $cp 'extensions\foss-remediator'), `
  (Join-Path $cp 'skills\foss-remediator'), `
  (Join-Path $cp 'hooks\foss-guardrails.json')

Remove-Item -Force -ErrorAction SilentlyContinue `
  (Join-Path $cp 'agents\foss-*.agent.md'), `
  (Join-Path $cp 'prompts\foss-*.prompt.md')
```

**Global User Install — macOS / Linux (Bash / Zsh):**

```bash
rm -rf \
  "$HOME/.copilot/extensions/foss-remediator" \
  "$HOME/.copilot/skills/foss-remediator" \
  "$HOME/.copilot/hooks/foss-guardrails.json"

rm -f "$HOME"/.copilot/agents/foss-*.agent.md "$HOME"/.copilot/prompts/foss-*.prompt.md
```

- **Remove MCP server entry from VS Code User `mcp.json`:** Open your VS Code User `mcp.json` and delete only the `"foss-remediator"` block inside `"servers"`:
  - **Windows:** `%APPDATA%\Code\User\mcp.json`
  - **macOS:** `~/Library/Application Support/Code/User/mcp.json`
  - **Linux:** `~/.config/Code/User/mcp.json`
- **If you also used `--copilot-workspace <repoDir>`:** Delete `.github/skills/foss-remediator/`, `.github/hooks/foss-guardrails.json`, `.github/agents/foss-*.agent.md`, `.github/prompts/foss-*.prompt.md`, remove `"foss-remediator"` from `.vscode/mcp.json`, and remove `.github/copilot-instructions.md` if it was created solely by this tool.

### D. Uninstall Portable Skill-Only (`~/.agents/skills/`)

```bash
# macOS / Linux
rm -rf ~/.agents/skills/foss-remediator ~/.agents/skills/secret-hygiene-skill

# Windows PowerShell
Remove-Item -Recurse -Force -ErrorAction SilentlyContinue "$HOME\.agents\skills\foss-remediator", "$HOME\.agents\skills\secret-hygiene-skill"
```

### E. Clean Up Run Reports, Environment Variables & Mounted SQLite Data (Optional)

1. **Per-repository run artifacts:** Delete `<target-repo>/.foss-remediator/`. Your source code and Git history are unaffected.
2. **Mounted SQLite database & daily snapshots (back up first if needed for audit!):** Delete `foss-ledger.sqlite` (along with SQLite WAL companion files `foss-ledger.sqlite-wal` and `foss-ledger.sqlite-shm` if present) and the `snapshots/` / `latest/` folders inside your mounted `FOSS_DATA_DIR` / `FOSS_LEDGER_DB_PATH` directory.
3. **Remove environment variables:** Clear `FOSS_LEDGER_DB_PATH`, `CYBER_LEDGER_DB_PATH`, `FOSS_DATA_DIR`, `CYBER_DATA_DIR`, `SONATYPE_IQ_URL`, `SONATYPE_IQ_USER`, `SONATYPE_IQ_PASSWORD`, and `SONATYPE_IQ_TOKEN` from your shell profile, CI secrets, or Docker run flags.
4. **Remove cloned repository (optional):** Delete your local `foss-remediator/` checkout folder.

### F. Verify Clean Uninstall (10-Second Check)

```bash
# For OpenCode — confirm foss-guardrail.ts is no longer listed
opencode --standalone --print-logs plugin list
```

For VS Code Copilot, reload the VS Code window (`Ctrl+Shift+P` -> `Developer: Reload Window`) and verify `foss-remediator` no longer appears under MCP servers.
