# VS Code GitHub Copilot Integration (`vscode-copilot-foss-remediator`)

Brings the **exact same polyglot FOSS remediation engine, 8 `foss_*` tools (via zero-dependency stdio MCP), and deterministic banking guardrails (`GR-001`..`GR-009` via Copilot `PreToolUse`/`PostToolUse` lifecycle hooks)** natively to **VS Code GitHub Copilot**!

## Global Install (Recommended — Zero Files in Target Repos)
```bash
npm run build:packages
node scripts/install-global.mjs --target vscode-copilot
```

Installs globally into:
- `~/.copilot/skills/foss-remediator/` (Copilot Agent Skill)
- `~/.copilot/hooks/foss-guardrails.json` (Deterministic `PreToolUse` / `PostToolUse` guardrails `GR-001`..`GR-009`)
- `~/.copilot/agents/` (`foss-orchestrator.agent.md`, `foss-review-summarizer.agent.md`)
- `~/.copilot/prompts/` (`foss-run.prompt.md`, `foss-gen-tests.prompt.md`, `foss-review-brief.prompt.md`)
- VS Code User `mcp.json` (`%APPDATA%\Code\User\mcp.json` on Windows, `~/Library/Application Support/Code/User/mcp.json` on macOS, `~/.config/Code/User/mcp.json` on Linux) registering the zero-dependency `foss-remediator` stdio MCP server.

## Optional Workspace Install (Team-Shared via Git)
```bash
node scripts/install-global.mjs --target vscode-copilot --copilot-workspace /path/to/repo
```
