# `@hkbank/opencode-v1-foss-guardrail` (OpenCode v1.19.x ONLY)

> **COMPATIBILITY RULE FOR CODING AGENTS — OPENCODE v1.19.x ONLY (SKIP INCOMPATIBLE PACKAGES!)**
> - **OpenCode v1 (`v1.19.x`) CANNOT use OpenCode v2 plugins (`packages/opencode-foss-guardrail/`).** When installing on OpenCode v1, install **ONLY** this package (`node scripts/install-global.mjs --target opencode-v1`) and **SKIP `packages/opencode-foss-guardrail/` (v2 ONLY)** and **`packages/vscode-copilot-foss-remediator/` (VS Code Copilot ONLY)**.
> - If you are running **OpenCode v2 (`v2.5+`)**, **SKIP this package** and install `packages/opencode-foss-guardrail/` via `node scripts/install-global.mjs --target opencode-v2` instead.

Native **OpenCode v1.19.x** plugin (`@opencode-ai/plugin`) providing:
1. Deterministic banking guardrails (`GR-001`..`GR-009` via `tool.execute.before` / `tool.execute.after`), tamper-evident JSONL audit logging, and all 8 polyglot `foss_*` tools (plus stdio MCP fallback) with **zero files inside target application repositories**.
2. **Robust Automatic Wake-Up Notification Mechanism** (`opencode-v1-wakeup.mjs`) compensating for OpenCode v1.19.x's lack of native background wake-up:
   - Tracks per-session `IDLE` / `BUSY` state via native `@opencode-ai/plugin` `event` hooks (`session.created`, `session.status`, `session.idle`, `session.error`, `session.deleted`) and tool hooks.
   - Watches `<workspace>/.foss-remediator/wake-bus/` (or `FOSS_WAKE_DIR` / `OPENCODE_WAKE_DIR`) via OS `fs.watch` doorbell (`< 50ms` instant wake when idle) plus a lightweight fallback sweep timer for mounted volumes.
   - Buffers wake events arriving while the session is **`BUSY`** (never drops or races active turns) and flushes them as **one coalesced, priority-ordered batch** the instant `session.idle` fires.
   - 3-Tier delivery cascade: `client.session.promptAsync` -> `client.session.prompt` (+ `client.tui.showToast`) -> out-of-process HTTP `POST /session/:id/prompt_async` (`OPENCODE_SERVER_URL`).
   - Built-in anti-loop guardrails: persisted `wake-cursor.json` at-most-once ack, `dedupKey` deduplication, `150ms` batch coalescing, per-hour rate cap, TTL expiry, and zero self-triggering on empty queues.

## Install Globally for OpenCode v1.19.x

```bash
npm run build:packages
node scripts/install-global.mjs --target opencode-v1
```

## Optional: Out-of-Process Background CLI Wake-Up Bridge

Point any background `daily-run` / `portfolio-run` CLI or cron job at the shared wake bus (or directly at your running OpenCode v1.19.x server):

```bash
# Option A: File doorbell (plugin auto-wakes your OpenCode v1.19.x session in <50ms)
node packages/cyber-core-harness/cli.mjs daily-run \
  --catalog org-repos.csv \
  --db-path /mnt/cyber-data/foss-ledger.sqlite \
  --wake-dir /path/to/workspace/.foss-remediator/wake-bus

# Option B: Direct HTTP prompt_async push (or standalone watcher daemon)
node packages/cyber-core-harness/cli.mjs wakeup watch \
  --wake-dir /path/to/workspace/.foss-remediator/wake-bus \
  --opencode-url http://127.0.0.1:4096
```
