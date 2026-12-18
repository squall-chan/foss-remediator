# CLI Reference, Daily Portfolio Automation & Adaptive Parallelism

This reference complements [SKILL.md](../SKILL.md) with concrete CLI workflows for the Cyber Core Harness (`node <cyber-core-harness>/cli.mjs ...`).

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
  --prune-workspaces [--resume] [--app-timeout-ms 600000] [--max-app-retries 2]
```

Read-only SQLite queries for dashboards, external apps, or other agents:

```bash
node <cyber-core-harness>/cli.mjs query app-breakdown --db-path /mnt/cyber-data/foss-ledger.sqlite [--app-id <app-id>] [--format markdown]
node <cyber-core-harness>/cli.mjs query executive-kpis --db-path /mnt/cyber-data/foss-ledger.sqlite --format markdown
node <cyber-core-harness>/cli.mjs query latest-by-app --db-path /mnt/cyber-data/foss-ledger.sqlite
node <cyber-core-harness>/cli.mjs query repo-bundles --db-path /mnt/cyber-data/foss-ledger.sqlite
node <cyber-core-harness>/cli.mjs query daily-diff --db-path /mnt/cyber-data/foss-ledger.sqlite
node <cyber-core-harness>/cli.mjs query trend --db-path /mnt/cyber-data/foss-ledger.sqlite --days 30
node <cyber-core-harness>/cli.mjs query search-cve --cve CVE-2022-42889 --db-path /mnt/cyber-data/foss-ledger.sqlite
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
```

## 3. Adaptive Parallelism, Caching & Offline Intel Failover

- **Default `main` Branch Checkout:** Checks out `main` (`--base-branch main`) and isolates edits on `foss-remediate/<runId>`.
- **Parent BOM Wave Ordering:** Runs all apps in parallel when no Parent BOM dependencies exist (`PARALLEL_SINGLE_WAVE`), or schedules Wave 0 Parent BOMs + independent apps ahead of Wave 1+ downstream consumers (`ADAPTIVE_DAG_WAVES`).
- **Eager Headroom Sizing:** Reserves `10%` CPU/RAM by default (min `512 MB`, up to `64` workers; `--reserve-ratio` / `FOSS_RESERVE_RATIO`), sizing workers by ecosystem RAM footprint (`256 MB` static, `768 MB` Node/Python, `1,536 MB` JVM) with AIMD throttle-down on low RAM or Nexus `429`/5xx spikes.
- **Deterministic-First & Caching:** Resolves Tracks A/B/C at `0` LLM tokens, supports bare Git mirrors (`--mirror-dir`), persistent TTL disk cache (`--disk-cache-dir`), unchanged-app CAS skipping (`--cas-cache`), and Shared-CVE Playbooks (`<outDir>/playbooks/`).
- **Sonatype IQ URL & Air-Gapped Sandbox Prefetch:** Pass `--iq-url <url>` (`SONATYPE_IQ_URL`) and `--nexus-urls <u1,u2>` (`NEXUS_URLS`). If internal IQ is unreachable after `10s`, failover queries OSV.dev, NVD, CISA KEV, and FIRST EPSS automatically. For zero-network sandboxes, pre-fetch outside and replay offline:
  ```bash
  node <cyber-core-harness>/cli.mjs prefetch-intel --csv <intake.csv> --out-dir .foss-intel [--iq-url <url>] [--nexus-url <url>]
  node <cyber-core-harness>/cli.mjs portfolio-run --csv <intake.csv> --intel-dir .foss-intel --offline
  ```
