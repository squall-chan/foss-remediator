# FOSS Remediator — Standalone OpenCode Multi-Agent & Skill Kit

This is a **100% self-contained, zero-code OpenCode starter kit** (pure Markdown agents, slash commands, skills, and `opencode.json` safety permissions). You can drop it directly into any repository or your global OpenCode config and run regulated minimal-impact FOSS vulnerability remediation immediately — **no external runtime, plugin, or database required**.

## What Is Included

- `opencode.json` — Sets `foss-orchestrator` as the default agent, loads `.opencode/OPENCODE_INSTRUCTIONS.md`, and enforces shell-level safety denies (`-DskipTests`, `-Dmaven.test.skip`, `--no-verify`, `git push --force`).
- `.opencode/agents/` — Lean 5-agent roster using OpenCode's native file, search, and shell tools:
  - `foss-orchestrator` (primary coordinator)
  - `foss-remediation-architect` (read-only dependency, reachability & OODA build-pivot strategist)
  - `foss-test-architect` (context-backed `P1`–`P12` LLM test synthesis + `sha256sum` baseline seal)
  - `foss-remediator` (minimal-impact surgical implementer with `<= 5` non-test files / `<= 150` lines budget)
  - `foss-review-summarizer` (read-only independent adversarial PR reviewer)
- `.opencode/commands/` — Ready-to-use slash commands: `/foss-preflight`, `/foss-triage`, `/foss-gen-tests`, `/foss-remediate`, `/foss-verify`, `/foss-run`, `/foss-review-brief`.
- `.opencode/skills/foss-remediator/` — Pure-Markdown `agentskills.io` skill (`SKILL.md` + `references/*.md`), including complete zero-harness manual recipes in `references/standalone-manual-workflow.md`.

## Quick Install (2 Minutes)

### Option 1 — Project-Level Install (Single Repository)
Copy `opencode.json` and `.opencode/` from this folder into the root of your target Git repository (or add `.opencode/` to `.git/info/exclude` if you do not want to commit agent files to the repo):

```bash
cp -R opencode.json .opencode /path/to/your-app-repo/
cd /path/to/your-app-repo
opencode
```

### Option 2 — Global User Install (Zero Files Added to Target Repos)
Copy `.opencode/agents`, `.opencode/commands`, and `.opencode/skills` into your OpenCode config directory (`~/.config/opencode/` on macOS/Linux, or `%USERPROFILE%\.config\opencode\` on Windows).

## Quick Usage

Inside OpenCode, run any slash command:
- `/foss-preflight` — Check build toolchain, clean branch from `main`, and `Agent.md`.
- `/foss-run` — Execute the full 6-phase standalone workflow (Triage -> LLM Tests & Seal -> Minimal Fix -> Real Build & 5-Oracle Verify -> 3-Tier `/workspace/{repoSlug}` Delivery -> Adversarial Review Brief).
- `/foss-triage` / `/foss-gen-tests` / `/foss-remediate` / `/foss-verify` / `/foss-review-brief` — Run any single phase on demand.

## Standalone Mode Characteristics

Because this kit contains **zero external automation engine**, all steps run directly through the LLM and your local CLI tools (`git`, `rg`/`grep`, `mvn`/`gradle`/`npm`/`pytest`/`go`/`dotnet`/`cargo`, `curl`, `sha256sum`, `tar`). It delivers the full methodology and 3-tier PR quality, while naturally operating **sequentially (one repo/pass at a time)** with higher LLM token consumption and prompt-level guardrail enforcement (backed by `opencode.json` shell denies).
