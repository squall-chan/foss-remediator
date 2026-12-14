# Polyglot Minimal-Impact FOSS Vulnerability Remediator

**Author:** Squall Chen

A banking-grade, **zero-code polyglot** FOSS vulnerability remediation framework, **portable Agent Skill (`agentskills.io`)**, and **global OpenCode v2 Guardrail Plugin (`@hkbank/opencode-foss-guardrail`)**. Built for regulated enterprise teams (HKMA SPM **TM-G-1** / **C-RAF**, OWASP A03, NIST SSDF) who need to remediate CVEs in low-test, naive-MVC applications **with minimal impact, high test confidence, zero big-bang refactoring, and zero files copied into target application repos**.

---

## Documentation Hub

| Guide | What You Will Learn |
| :--- | :--- |
| **[Background & Architecture Design](docs/ARCHITECTURE.md)** | Why naive upgrades/refactoring fail, 2-part global packaging (Portable Skill vs. Deterministic Plugin), zero-code polyglot registry, structural blast-radius scoring, 6-dimension confidence test math, and the independent adversarial review agent. |
| **[Installation & Configuration Guide](docs/INSTALLATION.md)** | 3-step global OpenCode v2 install (zero repo pollution), Skill-only portable mode, Nexus/Artifactory rollout, adding any new language via 15-line JSON, and connecting custom CVE/EOL feeds. |
| **[End-to-End Operational Workflow (SOP)](docs/workflow/remediation-workflow.md)** | Step-by-step Phase 0–6 playbook with exact OpenCode slash commands and standalone CLI commands, 5-track routing, guardrail reference (`GR-001`–`GR-009`), and HITL sign-off checklist. |
| **[Industry Research Foundation](docs/research/2026-12-11-foss-remediation-industry-research.md)** | Deep-dive industry benchmarks (OpenVEX, Reachability, Feathers Characterization & Seams, Pact, ISTQB RBT/EP/BVA, SWE-agent ACI). |

---

## Key Capabilities

- **Zero-Code Polyglot Support:** Ships **9 built-in declarative ecosystems** (`java-maven`, `java-gradle`, `node-npm`, `python-pip`, `go-mod`, `rust-cargo`, `dotnet-nuget`, `ruby-bundler`, `php-composer`) in [`adapters/registry.json`](adapters/registry.json) + CycloneDX/SPDX SBOM fallback + `<repo>/.foss-remediator/ecosystem.json` for any custom language or framework without writing JavaScript code.
- **Multi-Platform Native Support (Zero Repo Pollution):** One zero-dependency core engine powers **OpenCode v2.5+** (`@opencode/plugin`), **OpenCode v1.19.x** (`@opencode-ai/plugin`), **VS Code GitHub Copilot** (zero-dep stdio MCP server + deterministic `PreToolUse`/`PostToolUse` hooks + custom `.agent.md`/`.prompt.md`/skills), and any `agentskills.io` agent or CI pipeline.
- **5-Track SemVer Minor-First + `>= 3`-Month EOL Routing:**
  - **Track A:** Unreachable symbol → OpenVEX v0.2.0 `not_affected` (**0 edits**).
  - **Track B:** Dead unused dependency → baseline lock & safe removal.
  - **Track C (Try First):** Latest EOL-safe (`>= 90` days) same-major minor/patch upgrade.
  - **Track D:** Major version jump → mandatory coverage/impact deep-dive (`GR-007`) + 6-dimension confidence test suite before editing.
  - **Track E:** No upstream fix / all fixes `< 90` days EOL → 5-option architectural proposal pausing cleanly at `PROPOSAL_READY` (`GR-008`).
- **Context-Efficient Structural Source Map & Blast-Radius Analysis:** Caches `.foss-remediator/repo-map.json`, serves token-bounded dependency slices (`<= 1,500` tokens), traces exact `Entry Point -> Hops -> Sink (file:line)` code paths with Mermaid diagrams, and generates ecosystem-neutral FMEA tables.
- **6-Dimension Confidence Test Generation & Formula (`>= 80%` Gate):** Generates characterization, wire-contract seam, breaking-API delta, and offline exploit/clean-removal tests grounded in Michael Feathers, Pact, ISTQB, and OWASP ASVS, sealed by `GR-002`.
- **Deterministic OpenCode v2 Guardrails (`GR-001`–`GR-009`) + Independent Review Agent:** Enforces hard pre/post tool blocks outside the LLM loop, writes tamper-evident `.foss-remediator/audit-log.jsonl`, and includes `/foss-review-brief` (`foss-review-summarizer`) to audit diffs + test files into a crisp **60-second Executive Review Brief**.

---

## 3-Step Quickstart

```bash
# 1. Build the portable Skill and global OpenCode v2 Plugin packages
npm run build:packages

# 2. Verify all 46 polyglot, guardrail, packaging, and zero-code generalization tests
npm test

# 3. Install globally once (choose your platform — ZERO files added to app repos)
node scripts/install-global.mjs --target opencode-v2     # OpenCode v2.5+
node scripts/install-global.mjs --target opencode-v1     # OpenCode v1.19.x
node scripts/install-global.mjs --target vscode-copilot  # VS Code GitHub Copilot (MCP + Hooks + Agents)
node scripts/install-global.mjs --target all             # OpenCode v2 + VS Code Copilot together
```

Open any target repository in OpenCode v2 and invoke:
- `/foss-run .` — Full Phase 1–5 end-to-end remediation on the current repo
- `/foss-batch <ci-scan-report.csv>` — Multi-repo CI CSV portfolio intake & remediation
- `/foss-gen-tests . <CVE-ID>` — Generate 6-dimension confidence test plan, native scaffold, and readiness score
- `/foss-review-brief` — Run the independent read-only review agent to generate a 1-page Executive Review Brief

---

## Runnable Polyglot Examples Included

| Example Application | Ecosystem | CI CSV Input | Live OpenCode v2 E2E Verified |
| :--- | :--- | :--- | :--- |
| [`examples/java-springboot-remittance/`](examples/java-springboot-remittance/) | Java 17 / Spring Boot 3.2 (Maven) | [`examples/sample-ci-scan-report.csv`](examples/sample-ci-scan-report.csv) | 5 Tracks A–E, 25/25 Maven tests, 2 files / 23 lines |
| [`examples/react-remittance-portal/`](examples/react-remittance-portal/) | React 18 / Vite / Vitest (npm) | [`examples/sample-react-ci-scan-report.csv`](examples/sample-react-ci-scan-report.csv) | 5 Tracks A–E, 28/28 Vitest + Vite build, 2 source files |
| [`examples/python-flask-remittance/`](examples/python-flask-remittance/) | Python 3 / Flask / pytest (pip) | [`examples/sample-python-ci-scan-report.csv`](examples/sample-python-ci-scan-report.csv) | 5 Tracks A–E, 39/40 pytest (1 Track E gate), 2 files / 11 lines |

Run the automated Java E2E demo or a parallel multi-app portfolio run locally anytime:
```bash
npm run demo
node harness/cli.mjs portfolio-run --csv examples/sample-enterprise-portfolio.csv --concurrency 3
```

---

## Repository Structure

```text
foss-remediator/
├── packages/
│   ├── foss-remediator-skill/            # Portable agentskills.io Skill (SKILL.md + references + standalone CLI)
│   ├── opencode-foss-guardrail/          # Global OpenCode v2.5+ Plugin (@hkbank/opencode-foss-guardrail)
│   ├── opencode-v1-foss-guardrail/       # Global OpenCode v1.19.x Plugin (@hkbank/opencode-v1-foss-guardrail)
│   └── vscode-copilot-foss-remediator/   # VS Code GitHub Copilot (MCP + Hooks + Agents + Prompts + Skill)
├── adapters/
│   ├── registry.json                     # Zero-code declarative profiles for 9 ecosystems
│   ├── schema/adapter.schema.json        # Universal adapter contract
│   ├── java-maven/                       # Specialized Java/Maven adapter
│   ├── node-npm/                         # Specialized Node/React/Vitest adapter
│   ├── python-pip/                       # Specialized Python/Flask/pytest adapter
│   └── dotnet-nuget/                     # .NET/NuGet adapter
├── harness/
│   ├── cli.mjs                           # Language-agnostic deterministic CLI
│   ├── data/                             # Air-gapped CVE, EOL, and vulnerable-symbol catalogs (+ FOSS_CATALOG_DIR overlays)
│   ├── lib/                              # Core engine (generic-adapter, repo-map, sca-normalizer, test-generator, architectural-narrative, policy-engine, evidence-bundler, portfolio-orchestrator, markdown-lint, env-preflight)
│   └── tests/                            # 53 automated Node unit, polyglot & parallel portfolio tests
├── .opencode/                            # Source definitions for OpenCode v2 plugin, 6 agents, 10 commands, and skills
├── scripts/
│   ├── build-packages.mjs                # Syncs single source of truth into packages/
│   └── install-global.mjs                # Installs Skill + Global Plugin once (zero target-repo files)
├── examples/                             # Runnable Java Spring Boot, React.js, and Python Flask examples
└── docs/
    ├── ARCHITECTURE.md                   # Background & full architecture design
    ├── INSTALLATION.md                   # Step-by-step installation & zero-code customization guide
    └── workflow/remediation-workflow.md  # Phase 0–6 operational workflow SOP
```
