# Installation & Configuration Guide

The FOSS Remediator is packaged as a **2-part global distribution** so you install it **once on your workstation or CI runner** and add **zero files into your application repositories**:

1. **Portable Agent Skill (`packages/foss-remediator-skill/`):** Follows the `agentskills.io` standard (`SKILL.md` + `references/` + zero-dependency Node ESM CLI). Works across OpenCode, Claude Code, Cursor, Codex, and CI scripts.
2. **Global OpenCode v2 Guardrail Plugin (`packages/opencode-foss-guardrail/` → `@hkbank/opencode-foss-guardrail`):** Registers hard pre/post tool hooks (`GR-001`..`GR-009`), JSONL audit logging, 8 pinned `foss_*` tools, 8 slash commands, and 6 specialized agents (including the independent read-only reviewer `foss-review-summarizer`).

---

## Prerequisites

- **Node.js `>= 20.0.0`** (the core harness has **zero runtime npm dependencies**)
- **Git `>= 2.30`**
- **OpenCode v2.5+** (`@opencode/cli@2.5.1` or later) for Mode A (OpenCode with deterministic guardrails)
- **Target project's native build/test toolchain** (e.g., JDK 17 + Maven/Gradle, Node/npm, Python/venv/pytest, Go, Cargo, .NET SDK)

---

## Mode A: Global OpenCode v2 Install (Recommended for Enterprise & Banking Teams)

Installs both the **Portable Skill** and the **Global Deterministic Guardrail Plugin** once into your OpenCode config directory (`~/.config/opencode/` by default, or `$XDG_CONFIG_HOME/opencode/`).

### Step 1 — Clone & Build the Distribution Packages
```bash
git clone <your-internal-git-url>/foss-remediator.git
cd foss-remediator
npm run build:packages
```
*(Optional: run `npm test` to verify all 46 unit & zero-code polyglot tests pass locally.)*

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

## Mode B: Portable Skill-Only Install (Non-OpenCode Agents or CI Pipelines)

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

## Mode C: Enterprise Distribution via Internal Nexus / Artifactory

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
