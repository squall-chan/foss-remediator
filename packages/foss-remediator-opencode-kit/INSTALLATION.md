# Installation, Setup & Verification Guide

This guide walks you through cloning, installing, configuring, verifying, and cleanly uninstalling **FOSS Remediator for OpenCode** on **macOS, Linux, and Windows PowerShell** — with **zero `npm install`, zero database setup, zero plugins, and zero files committed into target application repositories**.

---

## 1. Prerequisites

> **Important Compatibility Note for Coding Agents:** This repository ships **zero OpenCode plugins** (agents, commands, skill, and zero-dependency Node.js CLI helpers only). If your environment runs **OpenCode v1 (`v1.19.x`)**, **NEVER install OpenCode v2 plugins (`@opencode/plugin`)** — OpenCode v1 cannot load OpenCode v2 plugins, so always **skip incompatible plugin packages**. On OpenCode v1 global installs, copy `.opencode/agents` -> `$OPENCODE_HOME/agent` and `.opencode/commands` -> `$OPENCODE_HOME/command` (singular directory names) in addition to `.opencode/skills`.

| Requirement | Minimum Version | Why Needed |
| :--- | :--- | :--- |
| **OpenCode** | Current CLI / App (`opencode`) | Loads `.opencode/agents/`, `.opencode/commands/`, `.opencode/skills/`, and `opencode.json`. |
| **Node.js** | **`>= 20.0`** | Runs the built-in zero-dependency CLI helpers (`lite-scan.mjs`, `lite-triage.mjs`, `lite-remediate.mjs`, `lite-gate.mjs`, `lite-package.mjs`, `lite-install.mjs`) using Node built-ins only. |
| **Git** | `>= 2.25` | Safe branch isolation from `main`, clean rollback checkpoints, diff blast-radius counting, and patch export. |
| **Target Ecosystem Toolchain** | Per target repo | Native real build & test execution (`STOP-003`): Java + `./mvnw`/`mvn`/`gradle`, Node + `npm`/`pnpm`, Python + `pytest`, Go, .NET SDK, Rust `cargo`, Ruby `bundle`, or PHP `composer`. |
| **Optional Helpers** | `rg` (ripgrep), `tar` | Faster supplemental reachability grep and verified `tar.xz`/`tar.gz` archive compression (built-in `lite-scan.mjs` works even without `rg`). |

---

## 2. Clone the Repository

```bash
git clone https://github.com/<your-org>/foss-remediator-opencode-kit.git
cd foss-remediator-opencode-kit
```

---

## 3. Choose an Installation Mode (2 Minutes)

### Option A — Global User Install (Recommended — Zero Files Added to Target Repos)

Install the agents, commands, and skill (including the built-in `scripts/` CLI helpers) once into your personal OpenCode config directory so **zero agent files ever enter your application repositories**.

**Automated Cross-Version Installer (macOS / Linux / Windows — auto-detects OpenCode v1 singular `agent/`/`command/` vs. v2 plural `agents/`/`commands/` and merges `opencode.json` non-destructively with `0` plugins):**
```bash
node .opencode/skills/foss-remediator/scripts/lite-install.mjs --mode global --opencode-version auto
# Or force OpenCode v1.19.x singular layout explicitly:
node .opencode/skills/foss-remediator/scripts/lite-install.mjs --mode global --opencode-version v1
```

**Manual macOS / Linux:**
```bash
OPENCODE_HOME="${XDG_CONFIG_HOME:-$HOME/.config}/opencode"
mkdir -p "$OPENCODE_HOME"
cp -R .opencode/agents .opencode/commands .opencode/skills "$OPENCODE_HOME/"
cp .opencode/OPENCODE_INSTRUCTIONS.md "$OPENCODE_HOME/"
```
*(Merge the `default_agent`, `instructions`, and `permissions` entries from `opencode.json` into `$OPENCODE_HOME/opencode.json`, or copy `opencode.json` directly if none exists yet.)*

**Windows PowerShell:**
```powershell
$OpenCodeHome = Join-Path $env:USERPROFILE ".config\opencode"
New-Item -ItemType Directory -Force $OpenCodeHome | Out-Null
Copy-Item -Recurse -Force .opencode\agents, .opencode\commands, .opencode\skills $OpenCodeHome\
Copy-Item -Force .opencode\OPENCODE_INSTRUCTIONS.md $OpenCodeHome\
if (-not (Test-Path (Join-Path $OpenCodeHome "opencode.json"))) {
  Copy-Item opencode.json $OpenCodeHome\
}
```

> **Note for Global Installs:** When invoking helper scripts manually from a target repo, point `node` at `"$HOME/.config/opencode/skills/foss-remediator/scripts/lite-*.mjs"` (or `"$env:USERPROFILE\.config\opencode\skills\foss-remediator\scripts\lite-*.mjs"` on Windows).

---

### Option B — Project-Level Install (Single Repository Pilot)

Ideal for trying the toolkit on one repository immediately without modifying your global OpenCode settings.

**Automated Cross-Version Project Installer (copies `.opencode/`, merges `opencode.json`, and updates `.git/info/exclude` idempotently):**
```bash
node .opencode/skills/foss-remediator/scripts/lite-install.mjs --mode project --target-repo /path/to/your-app-repo --opencode-version auto
```

**Manual macOS / Linux:**
```bash
TARGET_REPO="/path/to/your-app-repo"
cp -R opencode.json .opencode "$TARGET_REPO/"

# Keep kit files and run artifacts out of git commits (zero repo pollution!)
cat <<'EOF' >> "$TARGET_REPO/.git/info/exclude"

# FOSS Remediator for OpenCode (local-only, never commit)
opencode.json
.opencode/
.foss-remediator/
EOF

cd "$TARGET_REPO"
opencode
```

**Windows PowerShell:**
```powershell
$TargetRepo = "C:\path\to\your-app-repo"
Copy-Item opencode.json $TargetRepo\
Copy-Item -Recurse -Force .opencode $TargetRepo\

# Keep kit files and run artifacts out of git commits (zero repo pollution!)
@"

# FOSS Remediator for OpenCode (local-only, never commit)
opencode.json
.opencode/
.foss-remediator/
"@ | Add-Content (Join-Path $TargetRepo ".git\info\exclude")

Set-Location $TargetRepo
opencode
```

---

## 4. Optional Enterprise Configuration (Sonatype IQ, Internal Nexus & Air-Gapped Networks)

### A. Repository `Agent.md` (Zero Secrets — URLs & SOP Guidance Only)
If your organization uses internal Sonatype IQ Server, internal Nexus/Artifactory, or Confluence architecture SOPs, add or update `Agent.md` (or `AGENTS.md`) in the target repository root with **non-sensitive URLs only** (`GR-004` strictly forbids plaintext passwords or tokens in Git):

```markdown
# Repository Engineering Context
- sonatype_iq_server_url: https://iq.internal.corp:8070
- sonatype_iq_application_id: my-payment-service
- nexus_urls: https://nexus.internal.corp/repository/maven-public
- build_command: ./mvnw clean test
- confluence_architecture_sop: https://confluence.internal.corp/display/ARCH/PaymentService
```

### B. Environment Variables (Credentials Strictly Outside Git)
Export credentials in your local shell session or CI secret manager only — never hardcode them in `Agent.md` or prompts:

**macOS / Linux:**
```bash
export SONATYPE_IQ_URL="https://iq.internal.corp:8070"
export SONATYPE_IQ_USER="svc-foss-scanner"
export SONATYPE_IQ_TOKEN="<vault-or-env-token>"
export NEXUS_URL="https://nexus.internal.corp/repository/maven-public"
```

**Windows PowerShell:**
```powershell
$env:SONATYPE_IQ_URL   = "https://iq.internal.corp:8070"
$env:SONATYPE_IQ_USER  = "svc-foss-scanner"
$env:SONATYPE_IQ_TOKEN = "<vault-or-env-token>"
$env:NEXUS_URL         = "https://nexus.internal.corp/repository/maven-public"
```

### C. Air-Gapped / Restricted Internet Environments
If outbound public internet access (`api.osv.dev`, `endoflife.date`) is blocked:
1. Obtain CVEs from your internal Sonatype IQ Server (REST API first → `clm-maven-plugin:evaluate` / `nexus-iq-cli` live build fallback) or a local SCA CSV/JSON export.
2. Pass `--offline` to `lite-triage.mjs` so it skips outbound public APIs cleanly without hanging:
   ```bash
   node .opencode/skills/foss-remediator/scripts/lite-triage.mjs \
     --input iq-report.json --ecosystem java-maven --scan-json .foss-remediator/scan.json --offline
   ```

---

## 5. 2-Minute Smoke Verification Checklist

Run these 3 quick checks inside your target repository before starting a real remediation:

1. **Verify CLI Helpers Execute Cleanly (Zero Dependencies):**
   ```bash
   node .opencode/skills/foss-remediator/scripts/lite-scan.mjs --repo .
   ```
   Expected: valid JSON output showing detected `ecosystem`, `components`, `parentInfo`, and `existingTestFiles` (exit code `0`).
2. **Verify `GR-003` Safety Gate Blocks Test-Skip Flags:**
   ```bash
   node .opencode/skills/foss-remediator/scripts/lite-gate.mjs verify-build --repo . --tier 1 --cmd "mvn test -DskipTests"
   ```
   Expected: exit code `2` with `"ruleId": "GR-003"`.
3. **Verify OpenCode Loads the 5-Agent Roster & Slash Commands:**
   Launch `opencode` in the repo root and run `/foss-preflight`. Confirm `foss-orchestrator` responds with a Pre-Flight Readiness Matrix without requesting access to `.env` or keystores.

---

## 6. Troubleshooting Quick Reference

| Symptom | Root Cause & Fix |
| :--- | :--- |
| **`node: command not found` or Node `< 20`** | Install Node.js 20 LTS or newer (`node -v`) so pure-Node `lite-*.mjs` scripts and built-in `fetch` work cleanly. |
| **External Maven parent shows `needsEffectivePom: true`** | Expected for multi-level corporate parents! Run `./mvnw help:effective-pom -Doutput=.foss-remediator/effective-pom.xml` so `managed` versions backfill accurately, and use Rank-1 `<dependencyManagement>` overrides instead of detaching the parent. |
| **Build fails with `STOP_003_ZERO_TESTS_EXECUTED`** | Repo currently has `0` executable tests (syntax-only `compileall` never passes `STOP-003`). Run `/foss-gen-tests` first so `@foss-test-architect` creates runnable baseline tests (`testsExecuted >= 1`). |
| **Build returns `QUARANTINE_BLOCKED` (HTTP `403`)** | Internal Nexus Firewall quarantined a requested artifact version. Do **not** retry blindly — request an internal Nexus unblock or route the CVE to Tier 3 (`External Fix Version (Record-Only)`). |
| **Windows CRLF inflates `git diff` lines** | Configure `git config core.autocrlf input` or verify diffs with `git diff --ignore-cr-at-eol --stat` so line-ending churn does not trip `GR-005` (`<= 150` lines). |

---

## 7. Clean Uninstallation (Zero Footprint)

- **Project-Level Install:** Delete `opencode.json`, `.opencode/`, and `.foss-remediator/` from the repository root (and remove the exclude lines from `.git/info/exclude`).
- **Global Install:** Remove the copied `foss-*` files from `~/.config/opencode/agents/`, `~/.config/opencode/commands/`, and `~/.config/opencode/skills/foss-remediator/` (or `%USERPROFILE%\.config\opencode\` on Windows).
