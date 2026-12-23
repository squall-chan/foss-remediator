# CLI Reference, Daily Portfolio Automation & Adaptive Parallelism (Optional Harness Mode)

This reference complements [SKILL.md](../SKILL.md) with concrete CLI workflows when the optional **Cyber Core Harness** (`node <cyber-core-harness>/cli.mjs ...`) is installed alongside this skill.

> **Using This Skill Standalone (Without the Harness)?** Skip these CLI commands and follow [standalone-manual-workflow.md](standalone-manual-workflow.md) using native `git`, `rg`/`grep`, `mvn`/`npm`/`pytest`, `curl`, and `sha256sum`. Everything works end-to-end manually; the harness CLI below is purely an enterprise accelerator for `0`-token Quick Wins, adaptive DAG parallelism, SQLite persistence, `.xlsx` workbooks, and HTML dashboards.

## 1. Org-Wide Daily Run (Zero CVE IDs in Input)

Reads ONLY `(git_repo_url, application_id)` from your CSV catalog, resolves your internal Sonatype IQ Server URL from `Agent.md`, executes the resilient 5-lane pipeline, exports permanent per-Git-repo evidence bundles (`evidence-bundles/<repoSlug>/`), pushes completion webhooks (zero polling), and persists structured daily snapshots to a mounted SQLite file:

```bash
node <cyber-core-harness>/cli.mjs daily-run \
  --catalog org-repos.csv \
  --db-path /mnt/cyber-data/foss-ledger.sqlite \
  --data-dir /mnt/cyber-data \
  --post-scan-iq \
  --notify-webhook "$FOSS_NOTIFY_WEBHOOK_URL" \
  --no-heartbeat \
  --emit-tiered-packages \
  --workspace-root /workspace \
  --prune-workspaces [--resume] [--app-timeout-ms 1800000] [--max-app-retries 2]
```

> **Generous Activity-Aware Build Timeouts:** Defaults are ecosystem-aware (`20 min` Java/Maven/Gradle/Rust, `15 min` Node/Python/.NET/Go, `30 min` portfolio app budget, scaling with module count & historical duration up to `60 min`) and extend dynamically while compiler/test output is actively streaming so slow enterprise repos are never falsely treated as failed.

> **Senior Executive Reporting & Excel `.xlsx` Breakdown:** Every run emits a concise, data-centric `EXECUTIVE_PORTFOLIO_SUMMARY.md` (KPI scorecard, 3-tier delivery split, multi-run burn-down trend chart, Top-30 CVE ID breakdown) alongside a multi-sheet **`EXECUTIVE_CVE_BREAKDOWN.xlsx`** workbook.

Read-only SQLite queries for dashboards, external apps, or other agents:

```bash
node <cyber-core-harness>/cli.mjs query app-breakdown --db-path /mnt/cyber-data/foss-ledger.sqlite [--app-id <app-id>] [--format markdown]
node <cyber-core-harness>/cli.mjs query executive-kpis --db-path /mnt/cyber-data/foss-ledger.sqlite --format markdown
node <cyber-core-harness>/cli.mjs query latest-by-app --db-path /mnt/cyber-data/foss-ledger.sqlite
node <cyber-core-harness>/cli.mjs query repo-bundles --db-path /mnt/cyber-data/foss-ledger.sqlite
node <cyber-core-harness>/cli.mjs query daily-diff --db-path /mnt/cyber-data/foss-ledger.sqlite
node <cyber-core-harness>/cli.mjs query trend --db-path /mnt/cyber-data/foss-ledger.sqlite --days 30
node <cyber-core-harness>/cli.mjs query search-cve --cve CVE-2022-42889 --db-path /mnt/cyber-data/foss-ledger.sqlite
node <cyber-core-harness>/cli.mjs query value-streams --db-path /mnt/cyber-data/foss-ledger.sqlite
```

### Senior Executive & Custom HTML Dashboard Generation (Offline HTML + Live SQLite Server)
```bash
# Generate tailored standalone HTML dashboards from all rich SQLite context (4 presets or custom JSON spec)
node <cyber-core-harness>/cli.mjs dashboard generate --db-path /mnt/cyber-data/foss-ledger.sqlite --preset ciso-risk --out /mnt/cyber-data/CISO_RISK_DASHBOARD.html
node <cyber-core-harness>/cli.mjs dashboard generate --db-path /mnt/cyber-data/foss-ledger.sqlite --spec my-dashboard-spec.json --out /mnt/cyber-data/CUSTOM_DASHBOARD.html
node <cyber-core-harness>/cli.mjs dashboard context --db-path /mnt/cyber-data/foss-ledger.sqlite --prompt "Board briefing focusing on KEV aging & Tier-1 quick wins"
node <cyber-core-harness>/cli.mjs dashboard validate-html --db-path /mnt/cyber-data/foss-ledger.sqlite --html custom-draft.html --out /mnt/cyber-data/CUSTOM_VERIFIED.html
node <cyber-core-harness>/cli.mjs dashboard presets

# Standard executive export, live read-only server, optional value-stream mapping, and senior-aligned RAG policy (RAG is omitted until supplied!)
node <cyber-core-harness>/cli.mjs dashboard export --db-path /mnt/cyber-data/foss-ledger.sqlite --out /mnt/cyber-data/EXECUTIVE_DASHBOARD.html [--value-stream-map value-streams.csv] [--rag-policy rag-policy.json]
node <cyber-core-harness>/cli.mjs dashboard serve --db-path /mnt/cyber-data/foss-ledger.sqlite --port 8787 [--value-stream-map value-streams.csv] [--rag-policy rag-policy.json]
node <cyber-core-harness>/cli.mjs dashboard map-value-streams --db-path /mnt/cyber-data/foss-ledger.sqlite --map value-streams.csv
```

## 2. Single-Repo & Portfolio Commands

### Phase 0A — Restricted Environment Pre-Flight & SDLC Alignment
```bash
node <cyber-core-harness>/cli.mjs preflight --target <repoDir>
node <cyber-core-harness>/cli.mjs sdlc-context --target <repoDir> [--fetch-confluence]
```

### Phase 0B — Portfolio Parallel Run, Retry & Aggregation
```bash
node <cyber-core-harness>/cli.mjs portfolio-plan --csv <intake.csv> --repo-map <repo-map.json> --concurrency auto
node <cyber-core-harness>/cli.mjs portfolio-run --csv <inventory.csv> --out-dir .foss-remediator/portfolio --concurrency auto [--no-aggregate]
node <cyber-core-harness>/cli.mjs portfolio-retry --csv <inventory.csv> --out-dir .foss-remediator/portfolio --concurrency auto
node <cyber-core-harness>/cli.mjs portfolio-aggregate --out-dir .foss-remediator/portfolio
```

### Nexus Firewall Quarantined Baseline Recovery
If internal Nexus Firewall already quarantined a vulnerable baseline artifact (`403 Forbidden`), record quarantine evidence so Quick Wins (Tracks B/C) unblock while Scrutiny tracks (D/E) preserve sealed baseline tests (`GR-002`):
```bash
node <cyber-core-harness>/cli.mjs record-quarantine --target <repoDir> --cve <CVE-ID> --log <error-log> --seal <existing-tests>
```

### Phase 1 to Phase 5 — Single-Application Steps
```bash
node <cyber-core-harness>/cli.mjs triage --target <repoDir> --csv <ci-scan-report.csv> --min-eol-months 3
node <cyber-core-harness>/cli.mjs impact --target <repoDir> --cve <CVE-ID>
node <cyber-core-harness>/cli.mjs test-context --target <repoDir> --cve <CVE-ID>
node <cyber-core-harness>/cli.mjs gen-tests --target <repoDir> --cve <CVE-ID> --require-structured-comments
node <cyber-core-harness>/cli.mjs ci-gate --target <repoDir> --min-confidence 80 --run-build --run-mutation --require-golden-master --require-structured-comments
node <cyber-core-harness>/cli.mjs evidence --target <repoDir> --cve <CVE-ID> --summary "<concise rationale>"
node <cyber-core-harness>/cli.mjs review-report --target <repoDir> --test-summary "<test oracle summary>"
node <cyber-core-harness>/cli.mjs tiered-package --target <repoDir> --workspace-root /workspace [--no-compress]
```

### 3-Tier PR-Ready Packages under `/workspace/{repoSlug}`
Generates isolated developer PR packages under `/workspace/{repoSlug}/` (`tier-1-quick-wins/`, `tier-2-track-d-major/`, `tier-3-track-e-nofix-eol/`) with detailed reports and separate build logs (`tier-1/2/3-build.log`) placed outside each `pr-package/` folder, `{repoSlug}-cve-breakdown.xlsx`, SHA-256 integrity manifest, and extreme archive compression (`tar.xz -9e` -> `tar.zst --ultra -22` -> `tar.gz level 9`) followed by automatic removal of the uncompressed directory to reclaim disk space.

## 3. Adaptive Parallelism, Caching & Offline Intel Failover

- **Default `main` Branch Checkout:** Checks out `main` (`--base-branch main`) and isolates edits on `foss-remediate/<runId>`.
- **Parent BOM Wave Ordering:** Runs all apps in parallel when no Parent BOM dependencies exist (`PARALLEL_SINGLE_WAVE`), or schedules Wave 0 Parent BOMs + independent apps ahead of Wave 1+ downstream consumers (`ADAPTIVE_DAG_WAVES`).
- **Eager Headroom Sizing:** Reserves `10%` CPU/RAM by default (min `512 MB`, up to `64` workers; `--reserve-ratio` / `FOSS_RESERVE_RATIO`), sizing workers by ecosystem RAM footprint (`256 MB` static, `768 MB` Node/Python, `1,536 MB` JVM) with AIMD throttle-down on low RAM or Nexus `429`/5xx spikes.
- **Deterministic-First & Caching:** Resolves Tracks A/B/C at `0` LLM tokens, supports bare Git mirrors (`--mirror-dir`), persistent TTL disk cache (`--disk-cache-dir`), unchanged-app CAS skipping (`--cas-cache`), and Shared-CVE Playbooks (`<outDir>/playbooks/`).
- **Sonatype IQ REST->CLM Fallback, Tier 1 Minor-Fix Preservation & Air-Gapped Prefetch:** Pass `--iq-url <url>` (`SONATYPE_IQ_URL`) and `--nexus-urls <u1,u2>` (`NEXUS_URLS`). Discovery queries Sonatype IQ REST API v2 first behind an isolated REST breaker; **if REST fails/errors/times out/is stale, it automatically falls back to running `clm-maven-plugin:evaluate` Maven build** (or `nexus-iq-cli` for non-Maven) to generate the IQ report, while post-remediation rescans ALWAYS run live `clm-maven-plugin:evaluate`. All IQ remediation signals (`next-non-failing`, `next-no-violations`, `suggestedVersionChanges`, fixed ranges) and resolved parent-managed Maven versions are preserved into **Tier 1 Quick Wins**; if IQ is completely unreachable (`> 10s`) or recommends only a major jump, OSV.dev/NVD/KEV/EPSS fallback runs automatically. For zero-network sandboxes, pre-fetch outside and replay offline:
  ```bash
  node <cyber-core-harness>/cli.mjs prefetch-intel --csv <intake.csv> --out-dir .foss-intel [--iq-url <url>] [--nexus-url <url>]
  node <cyber-core-harness>/cli.mjs portfolio-run --csv <intake.csv> --intel-dir .foss-intel --offline
  ```
