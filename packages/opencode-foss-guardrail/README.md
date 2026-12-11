# `@hkbank/opencode-foss-guardrail`

Global OpenCode v2 plugin providing **deterministic banking guardrails (`GR-001`..`GR-009`)**, tamper-evident JSONL audit logging, and **8 pinned polyglot FOSS remediation tools** (`foss_state`, `foss_repo_map`, `foss_sca`, `foss_impact`, `foss_vex`, `foss_golden_master`, `foss_audit`, `foss_test_gen`) with **zero files copied into target application repositories**.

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
