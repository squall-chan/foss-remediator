# Bootstrapping the Operational Cyber Ontology via Internal Confluence MCP

> **Proprietary Core Feature Notice:** The Operational Cyber Ontology + Delta-Edge Knowledge Graph engine (`harness/core/intelligence/`) belongs strictly to the private **Cyber Core Harness (`@hkbank/cyber-core-harness`, `private: true`, `UNLICENSED`)**. It is intentionally kept out of the shareable thin pure-Markdown skill packages (`packages/foss-remediator-skill/`, `packages/skills/`).

This guide explains, step by step, how to connect the Cyber Core Harness to your **internal Confluence MCP server** so your organization's existing FOSS, Cyber, and SDLC Confluence pages automatically populate a certified, machine-enforceable ontology—persisted right alongside your mounted SQLite ledger.

---

## 1. How It Works (30-Second Overview)

Instead of hand-coding SLA matrices, approved replacement libraries, corporate Parent BOM ownership, or CAB/waiver policies in JSON, the bootstrapper reads **only** your whitelisted FOSS/Cyber/SDLC Confluence pages and builds a reviewed, versioned overlay:

```text
Agent.md (whitelisted URLs & spaces) + CLI flags
        │
        ▼
[1] Internal Confluence MCP (stdio JSON-RPC 2.0 / OpenCode MCP / offline map)
        │   (narrow CQL scoped ONLY to whitelisted spaces + FOSS/Cyber/SDLC keywords)
        ▼
[2] Hard Scope Firewall + Indirect Prompt-Injection Scrubber
        │   (blocks HR, Payroll, Legal, M&A, Board, Customer PII; strips hostile text)
        ▼
[3] Deterministic Table & Prose Extractor (0 LLM tokens!)
        │   + Optional Hybrid LLM Candidates (strict verbatim `exactQuote` verification)
        ▼
[4] Draft Artifacts Written Beside SQLite DB (<dirname(dbPath)>/ontology/)
        │   • ontology-bootstrap-draft.json
        │   • ONTOLOGY_BOOTSTRAP_REVIEW.md  ◄── Human Architect / AppSec Review
        ▼
[5] Certification (`ontology certify`)
        │   • Archives prior version to ontology/history/
        │   • Persists ontology-certified.json (auto-hydrates on DB rebuild!)
        │   • Compiles rules into SQLite WAL (Active in every subsequent daily-run)
        ▼
[6] Ongoing Drift Monitoring (`ontology check-drift`, < 500ms, 0 LLM tokens)
            • Compares stored Confluence `pageVersion` against live Confluence
```

---

## 2. Prerequisites & Supported Confluence MCP Servers

### Runtime Prerequisites
- **Node.js 22+** (`24` recommended for built-in `node:sqlite`).
- Built private Core Harness (`npm run build:packages` -> `packages/cyber-core-harness/cli.mjs`).
- A persistent mounted folder for your SQLite DB file (e.g., `/mnt/cyber-data/foss-ledger.sqlite` or `D:\cyber-data\foss-ledger.sqlite`). The ontology automatically persists right beside it in `<dirname(dbPath)>/ontology/`.

### Supported Confluence MCP Servers & Tool Auto-Discovery
The built-in zero-dependency stdio JSON-RPC client (`createConfluenceMcpClient` in `harness/core/intelligence/ontology-bootstrap.mjs`) connects to **any** standard MCP stdio server (such as `@atlassian/confluence-mcp`, `mcp-atlassian`, or an internal bank Confluence MCP binary).

On startup, it performs `initialize` (`protocolVersion: "2024-11-05"`) -> `tools/list` and automatically discovers:

| Capability | Auto-Matched MCP Tool Name Patterns | Arguments Passed |
| :--- | :--- | :--- |
| **Fetch Page by ID / URL** | `confluence_get_page`, `get_confluence_page`, `get-confluence-page`, `get_page`, or `/page.*get/i` | `{ pageId, page_id, url }` |
| **Scoped CQL Search** | `confluence_search`, `search_confluence`, `search_pages`, or `/cql/i` | `{ cql, limit }` |

When a search result returns page metadata without full body content, the client automatically follows up with the discovered `getPage` tool using `item.id` (capped at `maxPages = 20` per run).

### Credential Hygiene (`GR-004`)
- **NEVER** put Confluence passwords, Personal Access Tokens (PATs), or API keys in `Agent.md` or Git repositories.
- Inject credentials only via environment variables, Vault, or 1Password CLI (`op run`) at execution time.

**PowerShell (Windows):**
```powershell
$env:CONFLUENCE_URL       = "https://confluence.yourbank.internal"
$env:CONFLUENCE_USER      = "svc-cyber-ontology@yourbank.internal"
$env:CONFLUENCE_PAT       = "<injected-from-vault>"
$env:CONFLUENCE_MCP_CMD   = "npx -y @atlassian/confluence-mcp"
$env:FOSS_LEDGER_DB_PATH  = "D:\cyber-data\foss-ledger.sqlite"
```

**Bash / Zsh (macOS / Linux / CI Runner):**
```bash
export CONFLUENCE_URL="https://confluence.yourbank.internal"
export CONFLUENCE_USER="svc-cyber-ontology@yourbank.internal"
export CONFLUENCE_PAT="<injected-from-vault>"
export CONFLUENCE_MCP_CMD="npx -y @atlassian/confluence-mcp"
export FOSS_LEDGER_DB_PATH="/mnt/cyber-data/foss-ledger.sqlite"
```

---

## 3. Step 1 — Declare Whitelisted Seeds in `Agent.md` (Recommended)

Add a concise governance block to your org-level or repo-level `Agent.md` (or `AGENTS.md`). The bootstrapper reads these directives automatically via `extractAgentDirectives()`:

```markdown
# Cyber Governance & SDLC Context

- **Region:** HK
- **Regulatory Packs:** GLOBAL-CORE, HK-HKMA, PCI-DSS-4
- **Confluence Spaces:** HKSEC, SDLC, APPSEC
- **Jira Security Project:** HKSEC
- **Sonatype IQ Server URL:** https://iq.yourbank.internal:8070/nexus-iq

## Whitelisted FOSS / Cyber / SDLC Confluence Pages
- FOSS Patch SLA & HKMA Standard: https://confluence.yourbank.internal/wiki/spaces/HKSEC/pages/441001/HK-FOSS-Patch-SLA
- Approved Replacement Library Catalog: https://confluence.yourbank.internal/wiki/spaces/SDLC/pages/441002/Approved-FOSS-Replacements
- Corporate Parent BOM Ownership & CAB Gate: https://confluence.yourbank.internal/pages/viewpage.action?pageId=441003
```

### Supported Confluence URL Formats
- Confluence Cloud / Data Center Spaces: `https://confluence.yourbank.internal/wiki/spaces/<SPACE>/pages/<PAGE_ID>/<Title>`
- Confluence Server / Data Center ViewPage: `https://confluence.yourbank.internal/pages/viewpage.action?pageId=<PAGE_ID>`
- Confluence Display URL: `https://confluence.yourbank.internal/display/<SPACE>/<Title>`
- Confluence REST Content URL: `https://confluence.yourbank.internal/rest/api/content/<PAGE_ID>`

### Exact Scoped CQL Query Executed
When `Confluence Spaces` (or `--spaces`) are provided, the bootstrapper **never** crawls the entire wiki. It constructs a strictly scoped CQL query via `buildScopedConfluenceCql()`:

```sql
type = page AND space in ("HKSEC", "SDLC", "APPSEC") AND (text ~ "FOSS" OR text ~ "CVE" OR text ~ "Sonatype" OR text ~ "HKMA" OR text ~ "SDLC" OR text ~ "CAB" OR text ~ "patch SLA" OR text ~ "waiver" OR text ~ "approved library")
```

---

## 4. Step 2 — Confluence Page Formats That Parse at Zero LLM Tokens

Both Confluence **HTML storage tables** (`<table><tr><th>...</th></tr>...</table>`) and **Markdown pipe tables** are normalized automatically and parsed deterministically with **0 LLM tokens**.

### A. Patch SLA Matrix Table
Detected automatically when headers match `(severity|criticality)` + `(sla|days|target|remediation window)`:

| Tier | Severity | Patch SLA (Days) | Regulatory Control |
| :--- | :--- | :---: | :--- |
| Tier 1 | CRITICAL | 7 days | HKMA-TM-C-1-CRAF |
| Tier 1 | HIGH | 14 days | HKMA-TM-C-1-CRAF |
| Tier 2 | CRITICAL | 14 days | HKMA-TM-G-1 |
| Tier 2 | HIGH | 30 days | HKMA-TM-G-1 |

### B. Candidate Replacement Library Guidance Hints (Live-Verified Against Internal Nexus Golden Source!)
Detected automatically when headers match `(deprecated|sunset|eol|banned|vulnerable|legacy)` + `(approved|replacement|recommended|standard|target)`:

| Deprecated / EOL Library | Candidate Replacement Hint | Notes |
| :--- | :--- | :--- |
| `commons-httpclient:commons-httpclient` | `org.apache.httpcomponents.client5:httpclient5` | Mandatory TLS 1.3 + HKMA standard |
| `log4j:log4j` | `ch.qos.logback:logback-classic` | Approved logging baseline |
| `request` | `undici` | Node.js approved HTTP client |

> **Golden-Source Rule (Nexus Wins Over Stale Confluence):** Confluence is used strictly for **SOPs, SLAs, CAB/waiver governance, and candidate replacement guidance hints** — because wiki pages can become stale! At remediation time, **Internal Nexus is the authoritative Golden Source of Truth** (`resolveGoldenApprovedReplacement` in `nexus-registry.mjs`): every Confluence hint is verified live against internal Nexus. If Nexus confirms the library is available and non-quarantined, it is promoted as Option 1 with its exact **Nexus golden version** + Confluence SOP citation. If internal Nexus shows the Confluence hint is **quarantined or absent** (`STALE_OR_QUARANTINED_IN_NEXUS` / `MISSING_IN_NEXUS_UNVERIFIED`), the Core automatically **rejects the stale Confluence hint**, flags a **`STALE CONFLUENCE GUIDANCE REJECTED BY NEXUS`** warning in `REMEDIATION_PLAN_PROPOSAL.md`, and promotes a Nexus-verified alternative (or runtime standard library) instead!

### C. Corporate Parent BOM & Namespace Ownership Table
Detected automatically when headers match `(parent|bom|group|prefix|namespace)` + `(owner|team|platform|squad|repo)`:

| Corporate Parent BOM / Prefix | Owner Team |
| :--- | :--- |
| `com.yourbank.platform:` | Core-Platform-Engineering |
| `@yourbank-ui/` | Channels-Web-Platform |

### D. Deterministic Prose Rules (Waivers, Jira & CAB Gates)
Bullet points or sentences matching standard governance phrasing are also extracted deterministically:
- **Waivers & Jira:** `Security exceptions and waivers are capped at maximum 90 calendar days in Jira project: HKSEC (Issue Type: Security Exception, expiry customfield_10420).`
- **CAB & Four-Eyes SoD:** `Tier-1 production releases require CAB approval and four-eyes Segregation of Duties (author !== approver); changes are frozen during quarter-end change freeze windows.`
- **Policy FTS5 Search Chunks:** Every accepted page is automatically chunked by Markdown/HTML heading (`<= 900` chars/section, max `12` sections/page) into SQLite FTS5 so engineers and agents can query policy text instantaneously via `query search-knowledge`.

---

## 5. Step 3 — Run the Ontology Bootstrap (3 Modes)

### Mode A — Direct CLI via Internal Confluence MCP (Recommended for Automation & CI)

**Bash / Zsh:**
```bash
node packages/cyber-core-harness/cli.mjs ontology bootstrap \
  --agent-md Agent.md \
  --confluence-mcp-cmd "npx -y @atlassian/confluence-mcp" \
  --db-path /mnt/cyber-data/foss-ledger.sqlite
```

**PowerShell (Windows):**
```powershell
node packages/cyber-core-harness/cli.mjs ontology bootstrap `
  --agent-md Agent.md `
  --confluence-mcp-cmd "npx -y @atlassian/confluence-mcp" `
  --db-path D:\cyber-data\foss-ledger.sqlite
```

You can also pass explicit Confluence seeds directly on the CLI without an `Agent.md`:

```bash
node packages/cyber-core-harness/cli.mjs ontology bootstrap \
  --seed-urls "https://confluence.yourbank.internal/wiki/spaces/HKSEC/pages/441001/SLA,https://confluence.yourbank.internal/wiki/spaces/SDLC/pages/441002/Replacements" \
  --spaces "HKSEC,SDLC" \
  --region HK \
  --packs "GLOBAL-CORE,HK-HKMA,PCI-DSS-4" \
  --version "1.0.0-hk" \
  --confluence-mcp-cmd "npx -y @atlassian/confluence-mcp" \
  --db-path /mnt/cyber-data/foss-ledger.sqlite
```

#### Full CLI Flag Reference (`cli.mjs ontology bootstrap`)

| Flag | Default / Env Fallback | Purpose |
| :--- | :--- | :--- |
| `--db-path <file>` | `FOSS_LEDGER_DB_PATH` / `CYBER_LEDGER_DB_PATH` | Path to mounted SQLite DB file; ontology persists beside it in `<dirname(dbPath)>/ontology/` |
| `--ontology-dir <dir>` | `<dirname(dbPath)>/ontology` (`CYBER_ONTOLOGY_DIR`) | Optional explicit override for persisted ontology folder |
| `--agent-md <path>` | Auto-discovered if `--target <repoDir>` is passed | Reads whitelisted Confluence URLs, spaces, region, and regulatory packs |
| `--seed-urls <u1,u2>` | From `Agent.md` | Comma-separated whitelisted Confluence page URLs |
| `--page-ids <id1,id2>` | None | Comma-separated whitelisted Confluence numeric page IDs |
| `--spaces <s1,s2>` | From `Agent.md` | Comma-separated whitelisted Confluence space keys (e.g., `HKSEC,SDLC`) |
| `--region <code >` | `HK` (or from `Agent.md`) | Primary region (`HK`, `SG`, `EU`, `UK`, `US`, `AU`, `CH`) |
| `--packs <p1,p2>` | `GLOBAL-CORE,HK-HKMA` (for HK) | Active regulatory packs (`GLOBAL-CORE`, `HK-HKMA`, `PCI-DSS-4`, `EU-DORA`, `UK-PRA-FCA`, `US-FFIEC-NYDFS-SOX`, `SG-MAS-TRM`, `AU-APRA-CPS234`, `CH-FINMA`) |
| `--version <semver>` | `1.0.0-<region>` | Version tag for the bootstrapped ontology overlay |
| `--confluence-mcp-cmd <cmd>` | `CONFLUENCE_MCP_CMD` | Command string to spawn your internal Confluence MCP stdio server |
| `--confluence-map <json>` | None | Offline JSON map (`url`/`pageId` -> page payload) for air-gapped sandboxes |
| `--llm-candidates <json>` | None | Optional structured prose extractions requiring verbatim `exactQuote` provenance |
| `--auto-certify` | `false` | Auto-certifies **only** if `>= 1` page accepted AND `0` injection/provenance warnings |
| `--certified-by <name>` | `automated-scoped-bootstrap` | Auditor / architect identity recorded in certified metadata |

---

### Mode B — Interactive OpenCode Workflow (`/foss-bootstrap-ontology`)

If your Confluence MCP server is already configured inside **OpenCode** (`opencode.json`), you do not even need to pass `CONFLUENCE_MCP_CMD` separately:

1. Open OpenCode in your governance workspace and run:
   ```text
   /foss-bootstrap-ontology HKSEC,SDLC
   ```
2. OpenCode executes the 4-step workflow defined in `.opencode/commands/foss-bootstrap-ontology.md`:
   - Reads `Agent.md` via `foss_audit` (`action: "sdlc-context"`).
   - Fetches **only** the whitelisted FOSS/Cyber/SDLC pages via your configured Confluence MCP server.
   - Calls `foss_audit` (`action: "ontology-bootstrap"`)—running deterministic parsers first and verifying any optional unstructured prose `llmCandidates` verbatim against source text.
   - Shows you `<dirname(dbPath)>/ontology/ONTOLOGY_BOOTSTRAP_REVIEW.md` with exact `pageId` and `pageVersion` citations, then waits for your confirmation before calling `foss_audit` (`action: "ontology-certify"`).

---

### Mode C — Air-Gapped / Restricted Sandbox (`--confluence-map`)

If your sandbox has zero network access to Confluence, pre-export the whitelisted pages outside the sandbox into a JSON map file (`confluence-seed-map.json`):

```json
{
  "https://confluence.yourbank.internal/wiki/spaces/HKSEC/pages/441001/SLA": {
    "id": "441001",
    "spaceKey": "HKSEC",
    "version": { "number": 7 },
    "title": "HK Bank FOSS Vulnerability Patch SLA",
    "body": "| Tier | Severity | Patch SLA (Days) | Control |\n| --- | --- | --- | --- |\n| Tier 1 | CRITICAL | 7 days | HKMA-TM-C-1-CRAF |"
  }
}
```

Then run inside the air-gapped sandbox:

```bash
node packages/cyber-core-harness/cli.mjs ontology bootstrap \
  --agent-md Agent.md \
  --confluence-map confluence-seed-map.json \
  --db-path /mnt/cyber-data/foss-ledger.sqlite
```

---

### Optional: Hybrid Extraction for Unstructured Prose (`--llm-candidates`)

For complex policy paragraphs that do not follow a table layout, an LLM agent can emit a `--llm-candidates candidates.json` file. **Every candidate MUST include `provenance.pageId` and a verbatim `provenance.exactQuote` (`>= 8` characters) that exists verbatim (whitespace-normalized) inside the fetched Confluence page.** Any candidate whose quote cannot be verified verbatim is deterministically rejected and logged in `auditSummary.provenanceWarnings`.

```json
{
  "slaMatrix": [
    {
      "tier": 1,
      "severity": "CRITICAL",
      "maxDays": 5,
      "controlRef": "HKMA-OR-2-FPS",
      "provenance": {
        "pageId": "441001",
        "exactQuote": "FPS Tier-1 critical vulnerabilities must be patched within 5 calendar days."
      }
    }
  ],
  "approvedReplacements": [
    {
      "deprecatedPkg": "commons-httpclient:commons-httpclient",
      "approvedPkg": "org.apache.httpcomponents.client5:httpclient5",
      "notes": "Standardized TLS 1.3 HTTP client",
      "provenance": {
        "pageId": "441002",
        "exactQuote": "Replace legacy commons-httpclient with Apache HttpClient 5 (httpclient5)."
      }
    }
  ],
  "corporatePackagePrefixes": [
    {
      "prefix": "com.yourbank.platform:",
      "ownerTeam": "Platform-Core",
      "provenance": {
        "pageId": "441003",
        "exactQuote": "All com.yourbank.platform: parent BOMs are maintained by Platform-Core."
      }
    }
  ]
}
```

---

## 6. Step 4 — Review, Certify & Verify Mounted Persistence

### Files Persisted Right Alongside Your SQLite DB

After running `ontology bootstrap`, inspect `<dirname(dbPath)>/ontology/`:

```text
/mnt/cyber-data/
├── foss-ledger.sqlite                        # SQLite WAL ledger + compiled ontology & graph tables
└── ontology/
    ├── ontology-bootstrap-draft.json         # Extracted draft overlay awaiting review
    ├── ONTOLOGY_BOOTSTRAP_REVIEW.md          # 1-page human review sheet with pageId/pageVersion citations
    ├── ontology-certified.json               # Written by `ontology certify` (auto-hydrates on DB rebuild!)
    ├── drift-status.json                     # Written by `ontology check-drift`
    └── history/
        └── ontology-2026-12-17T01-30-00Z.json  # Immutable archive of every previous certified version
```

> **Auto-Hydration Guarantee:** If `foss-ledger.sqlite` is ever deleted, migrated, or recreated in a fresh sandbox container, simply pointing `--db-path` to the same mounted folder causes `openCyberLedger()` to **automatically re-hydrate** `ontology-certified.json` into SQLite on startup!

### Certify the Reviewed Draft

1. Open `<dirname(dbPath)>/ontology/ONTOLOGY_BOOTSTRAP_REVIEW.md` and verify the extracted SLAs, approved replacements, corporate prefixes, waiver rules, and any blocked out-of-scope pages.
2. *(Optional)* Hand-edit `ontology-bootstrap-draft.json` if you want to refine a rule before certifying.
3. Run certification:

```bash
node packages/cyber-core-harness/cli.mjs ontology certify \
  --certified-by "appsec-lead@yourbank.internal" \
  --db-path /mnt/cyber-data/foss-ledger.sqlite
```

### Verify the Active Certified Ontology in SQLite

```bash
# Inspect active ontology version, classes, regulatory packs, and certified overlay counts
node packages/cyber-core-harness/cli.mjs ontology schema \
  --db-path /mnt/cyber-data/foss-ledger.sqlite

# Run Closed-World SHACL-lite constraint validation (ONT-C01..ONT-C06)
node packages/cyber-core-harness/cli.mjs ontology validate \
  --jurisdiction HK-HKMA \
  --db-path /mnt/cyber-data/foss-ledger.sqlite
```

---

## 7. Step 5 — Ongoing Policy Drift Detection (`0` LLM Tokens)

Whenever AppSec updates a Confluence SLA table or approved replacement list, detect it in `< 500ms` without re-running full extraction:

```bash
node packages/cyber-core-harness/cli.mjs ontology check-drift \
  --confluence-mcp-cmd "npx -y @atlassian/confluence-mcp" \
  --db-path /mnt/cyber-data/foss-ledger.sqlite
```

Example output when Confluence page `441001` was updated from version `7` to version `8`:

```json
{
  "status": "DRIFT_DETECTED",
  "driftDetected": true,
  "ontologyVersion": "1.0.0-hk",
  "driftedPages": [
    {
      "pageId": "441001",
      "spaceKey": "HKSEC",
      "title": "HK Bank FOSS Vulnerability Patch SLA",
      "certifiedVersion": 7,
      "liveVersion": 8,
      "status": "DRIFT_DETECTED"
    }
  ]
}
```

When `driftDetected` is `true`, simply re-run `ontology bootstrap` -> review `ONTOLOGY_BOOTSTRAP_REVIEW.md` -> `ontology certify` (the previous certified version is archived automatically under `ontology/history/`).

---

## 8. Built-In Security Guardrails (Scope Firewall & Anti-Injection)

Every page returned by Confluence MCP passes through **three deterministic security gates** before a single rule is extracted:

1. **Hard Domain Scope Firewall (`evaluateScopeBoundary`):**
   - **Hard-blocked Confluence spaces:** `HR`, `PAYROLL`, `COMP`, `LEGAL`, `BOARD`, `MA`, `MERGER`, `DEALS`, `WEALTH`, `RETAIL_PII`, `CLIENT_DATA`, `TRADING_ALPHA`, `FINANCE_CLOSE`.
   - **Space whitelist enforcement:** If `--spaces` or `Agent.md` specifies `Confluence Spaces`, any page outside those spaces is rejected (`SPACE_NOT_WHITELISTED`).
   - **Sensitive content PII/PDPO block:** Rejects pages containing payroll/salary bands, M&A/board minutes, customer HKID/passport numbers, credit card PANs, or proprietary trading alpha markers.
   - **Positive signal requirement:** Rejects pages with zero FOSS, Cyber, or SDLC terminology (`NO_FOSS_CYBER_SDLC_SIGNAL`).
   - All blocked pages are transparently listed in Section 6 of `ONTOLOGY_BOOTSTRAP_REVIEW.md`.
2. **Indirect Prompt-Injection Scrubber (`sanitizeUntrustedConfluenceText`):**
   - Strips lines attempting to override instructions, bypass guardrails (`GR-001`..`GR-009`), force CVEs to `not_affected`, auto-merge without review, or exfiltrate secrets/env vars.
   - Any stripped line increments `auditSummary.injectionWarningsCount` and **automatically blocks `--auto-certify`**, forcing human inspection.
3. **Verbatim Provenance Gate (`verifyQuoteProvenance`) & Bounded Tier-1 Prose Reasoner (`v5.2`):**
   - Deterministic table/regex extraction runs first at **`0` LLM tokens**. Only when a sanitized, scope-approved Confluence page yields sparse structured rows (`< 2` extracted items) does `runOntologyBootstrap` optionally invoke the bounded **Tier-1 Flash Prose Reasoner** (`proseReasonerCallback`, routed via `inference-router.mjs` and tracked in `llm_invocations`) to mine SLAs, CAB freeze rules, corporate prefixes, and candidate replacement SOP hints buried in prose or merged tables.
   - Every LLM-proposed candidate (`slaMatrix`, `approvedReplacements`, `corporatePackagePrefixes`, `cabRules`) MUST carry an exact verbatim `exactQuote` (`>= 8` chars) present in the sanitized Confluence source text. Unverifiable rules are rejected, increment `provenanceRejectionsCount`, and force human review before `ontology certify` (and replacement hints remain verified live against **Internal Nexus as Golden Source** at remediation time).

---

## 9. Troubleshooting

| Symptom | Root Cause | Fix |
| :--- | :--- | :--- |
| `pagesAccepted: 0` with `SPACE_NOT_WHITELISTED` | Page belongs to a Confluence space not listed in `--spaces` or `Agent.md` | Add the space key to `Confluence Spaces:` in `Agent.md` (or `--spaces`) |
| `pagesAccepted: 0` with `NO_FOSS_CYBER_SDLC_SIGNAL` | Page lacks recognized FOSS/Cyber/SDLC keywords | Verify the seed URL points to an actual FOSS/Cyber/SDLC policy page |
| `Confluence MCP RPC 'initialize' timed out after 15000ms` | MCP server failed to start, hung waiting for interactive login, or wrote invalid stdio framing | Test running your `CONFLUENCE_MCP_CMD` directly in a terminal and confirm `CONFLUENCE_PAT` / `CONFLUENCE_URL` env vars are exported |
| `transportUsed: "confluence-mcp-stdio"` but 0 pages fetched | Custom corporate MCP server uses non-standard tool names | Ensure your MCP exposes a page-read tool matching `confluence_get_page` / `get_page` and search tool matching `confluence_search` / `cql` |
| `autoCertifyBlockedReason` returned with `DRAFT_PENDING_REVIEW` | Either `injectionWarningsCount > 0`, `provenanceRejectionsCount > 0`, or `pagesAccepted === 0` | Open `ONTOLOGY_BOOTSTRAP_REVIEW.md`, inspect flagged warnings, fix if needed, and certify manually via `cli.mjs ontology certify` |
| Fresh container rebuilt `foss-ledger.sqlite` | New empty SQLite file created on fresh runner | Mount the existing `<dataDir>/ontology/` folder beside `--db-path`; `openCyberLedger()` auto-hydrates `ontology-certified.json` automatically |
