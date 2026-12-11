# `@hkbank/opencode-v1-foss-guardrail` (OpenCode v1.19.x)

Native **OpenCode v1.19.x** plugin (`@opencode-ai/plugin`) providing the exact same deterministic banking guardrails (`GR-001`..`GR-009`, `tool.execute.before` / `tool.execute.after`), tamper-evident JSONL audit logging, and 8 polyglot `foss_*` tools (plus stdio MCP fallback) with **zero files inside target application repositories**.

## Install Globally for OpenCode v1.19.x

```bash
npm run build:packages
node scripts/install-global.mjs --target opencode-v1
```
