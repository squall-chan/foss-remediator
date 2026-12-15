# Installation & Configuration Guide

The FOSS Remediator is packaged as a **2-part global distribution** so you install it **once on your workstation or CI runner** and add **zero files into your application repositories**:

1. **Portable Agent Skill (`packages/foss-remediator-skill/`):** Follows the `agentskills.io` standard (`SKILL.md` + `references/` + zero-dependency Node ESM CLI). Works across OpenCode, Claude Code, Cursor, Codex, and CI scripts.
2. **Global OpenCode v2 Guardrail Plugin (`packages/opencode-foss-guardrail/` → `@hkbank/opencode-foss-guardrail`):** Registers hard pre/post tool hooks (`GR-001`..`GR-009`), JSONL audit logging, 8 pinned `foss_*` tools, 8 slash commands, and 6 specialized agents (including the independent read-only reviewer `foss-review-summarizer`).

---

## Prerequisites

- **Node.js `>= 20.0.0`** (the core harness has **zero runtime npm dependencies**)
- **Git `>= 2.30`**
- **OpenCode v2.5+** (`@opencode/cli@2.5.1` or later) for Mode A, **OpenCode v1.19.x** for Mode B, or **VS Code GitHub Copilot** for Mode C
- **Target project's native build/test toolchain** (e.g., JDK 17 + Maven/Gradle, Node/npm, Python/venv/pytest, Go, Cargo, .NET SDK)

---

## Environment Preparation Phase (Restricted Workstations & Corporate Sandboxes)

In restricted corporate or banking environments (e.g., locked-down developer VMs, sandboxed AI agent terminals, corporate TLS proxies, or internal Nexus/Artifactory mirrors), the **user** should complete **Environment Preparation** before invoking the remediation agent—especially where the user can install application runtimes and pull libraries via permitted internet or corporate mirrors, while the AI agent runs with restricted permissions:

### Step 0.1 — Install Application Runtimes & Verify `PATH`
Install the required runtime for each target repository (via your corporate software catalog or approved internet distribution) and confirm it resolves cleanly on `PATH`:
- **Java (Maven / Gradle):** JDK 17+ with `JAVA_HOME` configured (`java -version`).
- **Node / React / TypeScript:** Node.js `>= 20` and `npm` (`node -v && npm -v`).
- **Python (Flask / FastAPI / Django):** Python `>= 3.10` with `venv` (`python --version`).
- **Go / Rust / .NET:** `go version`, `cargo --version`, or `dotnet --version`.

### Step 0.2 — Configure Corporate TLS Proxy, Root CA & Package Mirrors (If Applicable)
If outbound traffic goes through a corporate proxy or internal Nexus/Artifactory mirror, configure TLS trust and registry URLs **before** downloading libraries:

| Ecosystem | Corporate CA / Proxy Env Vars | Registry / Mirror Config |
| :--- | :--- | :--- |
| **Java (Maven)** | Import corporate Root CA into JDK `cacerts` (or `-Djavax.net.ssl.trustStore=...`) | `~/.m2/settings.xml` (`<mirrors>`, `<proxies>`) |
| **Node / React (npm)** | `NODE_EXTRA_CA_CERTS=/path/to/corp-ca.pem`, `HTTPS_PROXY` | `.npmrc` (`registry=https://nexus.internal/repository/npm-group/`) |
| **Python (pip)** | `PIP_CERT=/path/to/corp-ca.pem`, `REQUESTS_CA_BUNDLE=...`, `HTTPS_PROXY` | `pip.conf` / `pip.ini` (`index-url = https://nexus.internal/repository/pypi/simple`) |
| **Go / .NET** | `SSL_CERT_FILE=/path/to/corp-ca.pem` | `GOPROXY=https://nexus.internal/repository/go-group/`, `NuGet.Config` |

### Step 0.3 — Pre-Install Libraries & Warm Local Caches (Confirm Green Baseline)
While your user shell has permitted internet or corporate mirror access, install baseline dependencies and verify the untouched repository passes its existing tests:

```bash
# Java (Maven) — warm ~/.m2 cache and verify baseline build
./mvnw -B dependency:go-offline test          # Windows: .\mvnw.cmd -B dependency:go-offline test

# React / Node (npm) — install node_modules and verify baseline tests & build
npm install --no-audit --no-fund && npm test

# Python (Flask / pip) — create isolated .venv, install requirements, verify baseline pytest
python -m venv .venv
./.venv/bin/python -m pip install -r requirements.txt   # Windows: .\.venv\Scripts\python.exe -m pip install -r requirements.txt
./.venv/bin/python -m pytest -q                         # Windows: .\.venv\Scripts\python.exe -m pytest -q
```

> **Tip for Sandboxed Agent Runs:** When the agent upgrades a vulnerable library during Phase 3 (Tracks C/D), the package manager will fetch the target version from the internet or your configured corporate mirror (`npm install`, `pip install <pkg>==<ver>`, or `mvnw`). Ensure your user shell / agent execution policy allows package fetches from your approved registry (or pre-cache approved upgrade versions in your local `~/.m2`, npm cache, or Python `wheelhouse/`).

### Step 0.4 — Run the Automated Pre-Flight Check (`preflight`)
Before starting Phase 1, run the deterministic pre-flight check against your target repository:

```bash
# Standalone CLI (from repo or installed skill)
node harness/cli.mjs preflight --target /path/to/target-repo

# Or inside OpenCode / VS Code Copilot
/foss-preflight
```
This inspects runtimes, lockfiles, local dependency caches, and `FOSS_CATALOG_DIR`, and writes a tailored **`.foss-remediator/ENV_PREPARATION_GUIDE.md`** confirming whether the environment is **`READY`** or listing the exact setup commands needed.

### Step 0.5 — Configure Internal Sonatype IQ & Sandbox Intel Pre-Fetching (Optional)
No Sonatype IQ URL is hardcoded anywhere in the framework—internal URLs are parsed dynamically from your CSV (preserving custom ports and reverse-proxy subpaths like `/nexus-iq`) or supplied explicitly via `--iq-url` / `SONATYPE_IQ_URL`:

| Variable / Flag | Purpose |
| :--- | :--- |
| `SONATYPE_IQ_URL` / `--iq-url <url>` | Your internal Sonatype IQ base URL (e.g., `https://iq.yourbank.internal:8070` or `https://tools.yourbank.internal/nexus-iq`). Resolves relative CSV report paths or overrides host/port. |
| `SONATYPE_IQ_USER` + `SONATYPE_IQ_PASSWORD` (or `SONATYPE_IQ_TOKEN`) | Credentials for live Sonatype IQ REST API v2 (`/raw` & `/policy`). |
| `SONATYPE_IQ_TIMEOUT_MS` | Timeout guard before tripping the origin circuit breaker and auto-failing over to parallel external reliable intel (**OSV.dev / NVD / KEV / EPSS**). Default: **`10000`** (10 seconds). |
| `NEXUS_URLS` / `--nexus-urls <u1,u2>` | One or **multiple internal/regional Nexus or Artifactory URLs** (comma-separated) queried in parallel during triage; any quarantine in any corporate registry is conservatively respected. |
| `FOSS_INTEL_DIR` / `--intel-dir <dir>` + `--offline` | Mount a pre-fetched offline intel bundle inside a restricted zero-network agent sandbox. |

**Host-to-Sandbox Pre-Fetch (when your agent sandbox cannot reach Sonatype IQ or Nexus):**
```bash
# 1. Run OUTSIDE the sandbox (workstation or CI prep stage with internal IQ/Nexus access)
node harness/cli.mjs prefetch-intel \
  --csv path/to/enterprise-inventory.csv \
  --out-dir .foss-intel \
  --iq-url https://your-internal-iq-host:8070 \
  --nexus-url https://your-internal-nexus-host

# 2. Run INSIDE the restricted sandbox (0 network calls)
node harness/cli.mjs portfolio-run \
  --csv path/to/enterprise-inventory.csv \
  --intel-dir .foss-intel \
  --offline
```

---

## Supported Coding Agents & Platforms (One Shared Core Engine)

| Platform | Guardrails (`GR-001`–`GR-009`) | 8 `foss_*` Tools | Install Command |
| :--- | :--- | :--- | :--- |
| **OpenCode v2.5+** | Native `@opencode/plugin` (`execute.before` / `execute.after`) | Pinned native tools (`tool.transform`) | `node scripts/install-global.mjs --target opencode-v2` |
| **OpenCode v1.19.x** | Native `@opencode-ai/plugin` (`tool.execute.before` / `after`) | Native v1 `tool()` + zero-dep stdio MCP | `node scripts/install-global.mjs --target opencode-v1` |
| **VS Code GitHub Copilot** | Deterministic Copilot `PreToolUse` / `PostToolUse` hooks (`copilot-hook.mjs`) | Zero-dep stdio MCP (`mcp-server.mjs`) | `node scripts/install-global.mjs --target vscode-copilot` |
| **Claude Code / Cursor / Codex / CI** | CI Gate Backstop (`scripts/cli.mjs`) | Portable `agentskills.io` Skill CLI + stdio MCP | `node scripts/install-global.mjs --skill-only --agents-skills-dir ~/.agents/skills` |

---

## Mode A: OpenCode v2.5+ Global Install (Recommended)

Installs both the **Portable Skill** and the **Global Deterministic Guardrail Plugin** once into your OpenCode config directory (`~/.config/opencode/` by default, or `$XDG_CONFIG_HOME/opencode/`).

### Step 1 — Clone & Build the Distribution Packages
```bash
git clone <your-internal-git-url>/foss-remediator.git
cd foss-remediator
npm run build:packages
```
*(Optional: run `npm test` to verify all 107 automated unit, polyglot, reachability, Parent BOM, event-driven DAG, CPU/RAM headroom, mandatory build verification, live progress/heartbeat, SOTA speed/token optimization, multi-Nexus, and IQ sandbox failover tests pass locally.)*

### Step 2 — Install Globally (Zero Target-Repo Pollution)
```bash
# Default install into ~/.config/opencode (or $XDG_CONFIG_HOME/opencode)
npm run install:global
```

**Isolated / Side-by-Side Install (recommended for pilot testing or CI runners):**
```bash
# Linux / macOS
node scripts/install-global.mjs --config-home /tmp/opencode-foss-config

# Windows PowerShell 5.1
node scripts/install-global.mjs --config-home D:\dev-cache\opencode-foss-config
```

What `install-global.mjs` installs cleanly outside your application repositories:
- `<configHome>/opencode/skills/foss-remediator/` — Portable `SKILL.md`, `references/`, and standalone `scripts/cli.mjs`
- `<configHome>/opencode/extensions/opencode-foss-guardrail/` — Vendored polyglot engine + plugin bundle
- `<configHome>/opencode/plugins/foss-guardrail.ts` — Auto-discovered OpenCode v2 global plugin entrypoint
- `<configHome>/opencode/commands/foss-*.md` — Global slash commands (`/foss-batch`, `/foss-run`, `/foss-triage`, `/foss-gen-tests`, `/foss-characterize`, `/foss-remediate`, `/foss-verify`, `/foss-review-brief`)
- `<configHome>/opencode/agents/foss-*.md` — Least-privilege SoD agents (`foss-orchestrator`, `foss-triage`, `foss-test-architect`, `foss-remediator`, `foss-verifier`, `foss-review-summarizer`)
- Merges `deny` shell rules (`-DskipTests`, `-Dmaven.test.skip`, `--no-verify`, `git push --force`) safely into `<configHome>/opencode/opencode.json` without overwriting your existing model/API key configuration.

### Step 3 — Verify Plugin Discovery in Any Application Repository
Open any clean application repository (with **zero** `.opencode/` files inside it) and verify OpenCode loads the plugin with zero errors:

```bash
# Linux / macOS
cd /path/to/any-app-repo
opencode --standalone --print-logs plugin list

# Windows PowerShell (when using an isolated --config-home)
$env:XDG_CONFIG_HOME = 'D:\dev-cache\opencode-foss-config'
Set-Location 'D:\path\to\any-app-repo'
opencode --standalone --print-logs plugin list
```
Confirm the startup logs show `loading plugin ... foss-guardrail.ts` with zero errors.

---

## Mode B: OpenCode v1.19.x Global Install

For teams pinned on **OpenCode v1.19.x** (`@opencode-ai/plugin` API):

```bash
npm run build:packages
node scripts/install-global.mjs --target opencode-v1
```

This installs cleanly outside your application repositories:
- `<configHome>/opencode/skills/foss-remediator/` (portable Skill)
- `<configHome>/opencode/extensions/opencode-v1-foss-guardrail/` + `<configHome>/opencode/plugin/foss-guardrail.ts` (`@opencode-ai/plugin` `tool.execute.before` / `tool.execute.after` enforcing `GR-001`..`GR-009`)
- `<configHome>/opencode/command/` & `<configHome>/opencode/agent/`
- Merges `"plugin": ["file:///.../plugin/foss-guardrail.ts"]` AND a local stdio MCP entry (`mcp["foss-remediator"]`) into `<configHome>/opencode/opencode.json` so all 8 `foss_*` tools work reliably across every v1.19.x build.

---

## Mode C: VS Code GitHub Copilot Install (Agent Mode + Deterministic Guardrails)

Brings the **exact same 8 `foss_*` tools (via zero-dependency stdio MCP)** AND **deterministic `GR-001`..`GR-009` guardrails (via Copilot `PreToolUse` / `PostToolUse` lifecycle hooks)** natively to VS Code GitHub Copilot:

### Global User Install (Zero Files in Target Repos)
```bash
npm run build:packages
node scripts/install-global.mjs --target vscode-copilot
```

What gets installed automatically:
- `~/.copilot/skills/foss-remediator/` — Native Copilot Agent Skill
- `~/.copilot/hooks/foss-guardrails.json` — Deterministic `PreToolUse`/`PostToolUse` hooks running `copilot-hook.mjs` (`GR-001`..`GR-009` + `.foss-remediator/audit-log.jsonl`)
- `~/.copilot/agents/` — `foss-orchestrator.agent.md` & `foss-review-summarizer.agent.md`
- `~/.copilot/prompts/` — `/foss-run`, `/foss-gen-tests`, `/foss-review-brief`
- VS Code User `mcp.json` (`%APPDATA%\Code\User\mcp.json` on Windows, `~/Library/Application Support/Code/User/mcp.json` on macOS, `~/.config/Code/User/mcp.json` on Linux) registering the zero-dependency `foss-remediator` stdio MCP server.

### Optional Team-Shared Workspace Install (Committed in Git)
```bash
node scripts/install-global.mjs --target vscode-copilot --copilot-workspace /path/to/app-repo
```
Creates `.vscode/mcp.json`, `.github/copilot-instructions.md`, `.github/agents/`, `.github/prompts/`, `.github/hooks/foss-guardrails.json`, and `.github/skills/foss-remediator/`.

### Install Both OpenCode v2 + VS Code Copilot Together
```bash
node scripts/install-global.mjs --target all
```

---

## Mode D: Portable Skill-Only Install (Non-OpenCode Agents or CI Pipelines)

If your team uses Claude Code, Cursor, Codex, Antigravity, or pure CLI/CI automation without OpenCode v2:

```bash
npm run build:packages
node scripts/install-global.mjs --skill-only --agents-skills-dir ~/.agents/skills
```

You can now run the zero-dependency CLI directly from the installed skill directory against any repository:
```bash
node ~/.agents/skills/foss-remediator/scripts/cli.mjs --help
```

> **Governance Reminder:** In Skill-Only mode, `SKILL.md` guidance is probabilistic. Always pair Skill-Only mode with a **CI PR gate** running `cli.mjs review-report` / `cli.mjs rescan` so blast-radius budgets, sealed tests, and CVE clearance remain deterministically enforced before merge.

---

## Mode E: Enterprise Distribution via Internal Nexus / Artifactory

For bank-wide rollout across hundreds of developer workstations:
1. Run `npm run build:packages`.
2. Publish `packages/opencode-foss-guardrail/` (`@hkbank/opencode-foss-guardrail`) to your internal npm registry (Nexus/Artifactory).
3. Distribute `packages/foss-remediator-skill/` via your internal developer workstation bootstrapper or dotfile image into `~/.agents/skills/foss-remediator/` and `~/.config/opencode/skills/foss-remediator/`.

---

## Zero-Code Customization (No JavaScript Edits Needed)

### 1. Supporting a Brand-New Language or Internal Framework
Nine ecosystems (`java-maven`, `java-gradle`, `node-npm`, `python-pip`, `go-mod`, `rust-cargo`, `dotnet-nuget`, `ruby-bundler`, `php-composer`) plus CycloneDX/SPDX SBOM fallback work out of the box via [adapters/registry.json](../adapters/registry.json).

For any other language or internal framework, drop a declarative JSON file at `<target-repo>/.foss-remediator/ecosystem.json`:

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
The engine will immediately auto-detect the repo, parse dependencies, build `repo-map.json`, trace reachability, generate a language-neutral `TEST_SPEC_<CVE>.md`, and emit `HUMAN_REVIEW_REPORT.md` with **0 lines of code**.

### 2. Connecting Internal CVE / EOL Feeds (Air-Gapped or Live Overlays)
- **Scanner Formats Supported Directly (no catalog edit needed):** Trivy JSON, Google OSV-Scanner JSON, CycloneDX 1.5, SARIF, and CI CSV (`github_url, cve_id` + optional `component, fixed_versions, severity`).
- **Enterprise Catalog Overlays:** Set `FOSS_CATALOG_DIR=/path/to/bank-security-feeds` (or place JSON overlays inside `<target-repo>/.foss-remediator/`) containing any of:
  - `cve-catalog.json`
  - `eol-lifecycle.json`
  - `vulnerable-symbols.json`

---

## Troubleshooting & Platform Notes

- **Windows PowerShell 5.1 Headless OpenCode Runs:** Pipe empty stdin (`"" | opencode --standalone run --auto -m <provider/model> "<prompt>"`) so headless runs do not wait on stdin EOF.
- **Windows PowerShell Maven `-D` Properties:** Always quote dotted Maven flags (e.g., `".\mvnw.cmd -B clean test \"-Dfoss.verify.exploits=true\""`) so PowerShell does not split on `.`.
- **Clean State Reset:** All run state lives exclusively in `<target-repo>/.foss-remediator/`. Removing that folder resets a test run cleanly without touching your Git history (remember to keep `.foss-remediator/` out of production commits or archive only the evidence bundle per your CAB process).
