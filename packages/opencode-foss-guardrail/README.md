# `@hkbank/opencode-foss-guardrail` (OpenCode v2.5+ ONLY)

> **INCOMPATIBILITY WARNING FOR CODING AGENTS — SKIP ON OPENCODE v1!**
> This package targets **OpenCode v2.5+ (`@opencode/plugin` `^2.5.0`) ONLY**. **OpenCode v1 (`v1.19.x`) CANNOT load or execute OpenCode v2 plugins.**
> - If you are running **OpenCode v1 (`v1.19.x`)**, **SKIP this package completely** and install `packages/opencode-v1-foss-guardrail/` via `node scripts/install-global.mjs --target opencode-v1` instead!
> - If you are running **VS Code GitHub Copilot**, **SKIP this package** and use `packages/vscode-copilot-foss-remediator/` (`--target vscode-copilot`).

Global OpenCode v2 plugin providing **deterministic banking guardrails (`GR-001`..`GR-010v2`, `STOP-003`)**, tamper-evident JSONL audit logging, and pinned polyglot FOSS remediation tools with **zero files copied into target application repositories**.

## Global Installation (Recommended Enterprise Pattern)

1. Build the packages from the repository root:
   ```bash
   node scripts/build-packages.mjs
   ```
2. Install globally once into OpenCode's config home (`~/.config/opencode` by default, or pass `--config-home <dir>`):
   ```bash
   node scripts/install-global.mjs
   ```
3. Or publish `@hkbank/opencode-foss-guardrail` to internal Nexus/Artifactory and reference its plugin directory in `~/.config/opencode/opencode.json`:
   ```json
   {
     "plugins": [
       "/path/to/extensions/opencode-foss-guardrail/plugins"
     ]
   }
   ```
4. Pair with the portable Agent Skill (`packages/foss-remediator-skill/`) installed into `~/.config/opencode/skills/foss-remediator/` (and `~/.agents/skills/foss-remediator/`).
