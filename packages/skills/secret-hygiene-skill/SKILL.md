---
name: secret-hygiene
description: Pure-Markdown cyber skill equipped onto the Cyber Core Harness to detect hardcoded credentials, private keys, and API tokens daily across an organization's repositories with structured SQLite WAL snapshots and daily diffs.
cyber_task: secret-hygiene
version: 1.0.0
guardrails: GR-004,STOP-001
---

# Secret & Credential Hygiene Skill (Pure-Markdown External Skill)

This skill is distributed as **100% pure Markdown** with zero embedded proprietary runtime code. It equips onto the **Cyber Core Harness** (`cyber-core`) so teams can run daily organization-wide credential hygiene checks alongside FOSS remediation using the same DAG scheduler, live `[ALIVE]` heartbeat, SQLite WAL ledger, immutable daily snapshots, daily diffs, and read-only cross-agent `foss_query` MCP/CLI.

## Engineering Principles

1. **Zero Plaintext Secrets in Git (`GR-004`):** Never commit AWS access keys (`AKIA*`/`ASIA*`), PEM private keys, platform PATs (`ghp_*`, `xox*`, `sk-*`), or literal database/Sonatype IQ passwords.
2. **Store URLs in `Agent.md`, Secrets in Vault/Env:** Server URLs (e.g., Sonatype IQ, Confluence, Nexus) belong in `Agent.md`; credentials must be injected at runtime via Vault, 1Password CLI, or CI secret stores.
3. **Daily Diff & Escalation:** Any `NEW_DEPENDENCY_COMMIT` secret finding triggers immediate key rotation and PR block.

## Usage with the Core Cyber Harness

```bash
# Run daily org-wide secret hygiene scan from the same (git_repo_url, application_id) catalog
node <cyber-core-harness>/cli.mjs daily-run \
  --catalog org-repos.csv \
  --task secret-hygiene \
  --data-dir .foss-remediator/cyber-ledger

# Query latest open secret findings grouped by application_id
node <cyber-core-harness>/cli.mjs query \
  --store .foss-remediator/cyber-ledger \
  --task secret-hygiene \
  --action latest-by-app
```
