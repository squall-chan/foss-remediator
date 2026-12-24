#!/usr/bin/env node
/**
 * Builds all distribution packages with STRICT SEPARATION between:
 *
 *  [EXTERNAL / SHAREABLE — ZERO PROPRIETARY JS CODE / ZERO PRIVATE CORE IP]
 *   1. packages/foss-remediator-skill/              (Dual-Mode Pure-Markdown agentskills.io Skill: SKILL.md + references/*.md ONLY)
 *   2. packages/foss-remediator-opencode-kit/       (Standalone Carved-Out OpenCode Multi-Agent + Skill Kit: .opencode/ Markdown + degraded zero-dep lite scripts + opencode.json)
 *   3. packages/skills/secret-hygiene-skill/        (Pure-Markdown second Cyber Skill demonstrating multi-task core versatility)
 *
 *  [PRIVATE / INTERNAL CORE HARNESS & PLATFORM ADAPTERS]
 *   4. packages/cyber-core-harness/                 (Private Cyber Core Harness: CLI + MCP Server + Pluggable Skill Engine + SQLite WAL Ledger)
 *   5. packages/opencode-foss-guardrail/            (OpenCode v2.5+ Plugin — @opencode/plugin)
 *   6. packages/opencode-v1-foss-guardrail/         (OpenCode v1.19.x Plugin — @opencode-ai/plugin)
 *   7. packages/vscode-copilot-foss-remediator/     (VS Code GitHub Copilot — MCP Server + Pre/Post Hooks + Agents + Prompts)
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  assertCoreIntelligencePresent,
  assertNoProprietaryCoreLeakage,
  assertPureMarkdownDir,
  assertStandaloneOpenCodeKitSafe,
  REQUIRED_CORE_INTELLIGENCE_FILES
} from './ip-boundary-check.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

// Cross-process lock so parallel test workers invoking build-packages.mjs never race on fs.rmSync/cpSync
const LOCK_PATH = path.join(os.tmpdir(), 'foss-remediator-build-packages.lock');
function acquireBuildLock(timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs;
  const sleepBuf = new Int32Array(new SharedArrayBuffer(4));
  while (Date.now() < deadline) {
    try {
      const fd = fs.openSync(LOCK_PATH, 'wx');
      fs.writeFileSync(fd, `${process.pid}:${Date.now()}`, 'utf8');
      fs.closeSync(fd);
      return true;
    } catch {
      try {
        const st = fs.statSync(LOCK_PATH);
        if (Date.now() - st.mtimeMs > 30000) {
          fs.unlinkSync(LOCK_PATH);
          continue;
        }
      } catch {
        // already released
      }
      Atomics.wait(sleepBuf, 0, 0, 40);
    }
  }
  return false;
}
function releaseBuildLock() {
  try {
    fs.unlinkSync(LOCK_PATH);
  } catch {
    // ignore
  }
}
acquireBuildLock();
process.on('exit', releaseBuildLock);

const SKILL_DIR = path.join(ROOT, 'packages', 'foss-remediator-skill');
const OPENCODE_KIT_DIR = path.join(ROOT, 'packages', 'foss-remediator-opencode-kit');
const EXTRA_SKILLS_DIR = path.join(ROOT, 'packages', 'skills');
const CORE_HARNESS_DIR = path.join(ROOT, 'packages', 'cyber-core-harness');
const PLUGIN_V2_DIR = path.join(ROOT, 'packages', 'opencode-foss-guardrail');
const PLUGIN_V1_DIR = path.join(ROOT, 'packages', 'opencode-v1-foss-guardrail');
const COPILOT_DIR = path.join(ROOT, 'packages', 'vscode-copilot-foss-remediator');

const COPY_SLEEP_BUF = new Int32Array(new SharedArrayBuffer(4));
function copyFileSafe(s, d) {
  try {
    if (fs.existsSync(d)) {
      const sBuf = fs.readFileSync(s);
      const dBuf = fs.readFileSync(d);
      if (sBuf.equals(dBuf)) return;
    }
  } catch {
    // fall through to copy
  }
  for (let attempt = 0; attempt < 5; attempt++) {
    try {
      fs.copyFileSync(s, d);
      return;
    } catch (err) {
      if (attempt === 4) throw err;
      Atomics.wait(COPY_SLEEP_BUF, 0, 0, 50 * (attempt + 1));
    }
  }
}

function writeFileSafe(d, content) {
  const nextBuf = Buffer.from(String(content), 'utf8');
  try {
    if (fs.existsSync(d) && fs.readFileSync(d).equals(nextBuf)) return;
  } catch {
    // fall through to write
  }
  for (let attempt = 0; attempt < 5; attempt++) {
    try {
      fs.writeFileSync(d, nextBuf);
      return;
    } catch (err) {
      if (attempt === 4) throw err;
      Atomics.wait(COPY_SLEEP_BUF, 0, 0, 50 * (attempt + 1));
    }
  }
}

function copyCleanDir(src, dst, { exclude = new Set() } = {}) {
  // Sync in-place (overwrite only changed files + prune removed entries) so concurrent test readers on Windows
  // never hit ENOENT, EPERM, or transient UNKNOWN copyfile races!
  fs.mkdirSync(dst, { recursive: true });
  const srcEntries = fs.readdirSync(src, { withFileTypes: true });
  const keepNames = new Set();
  for (const entry of srcEntries) {
    if (exclude.has(entry.name)) continue;
    keepNames.add(entry.name);
    const s = path.join(src, entry.name);
    const d = path.join(dst, entry.name);
    if (entry.isDirectory()) {
      copyCleanDir(s, d, { exclude });
    } else if (entry.isFile()) {
      copyFileSafe(s, d);
    }
  }
  for (const existing of fs.readdirSync(dst, { withFileTypes: true })) {
    if (!keepNames.has(existing.name)) {
      fs.rmSync(path.join(dst, existing.name), { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
  }
}

const HARNESS_EXCLUDES = new Set(['tests', 'run-java-demo.mjs', 'node_modules', '.git']);
const ADAPTER_EXCLUDES = new Set(['node_modules', '.git']);

// 1. Enforce STRICT Pure-Markdown + Zero-Proprietary-Graph/Ontology IP separation on external skills
fs.rmSync(path.join(SKILL_DIR, 'scripts'), { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
assertPureMarkdownDir(SKILL_DIR);
assertNoProprietaryCoreLeakage(SKILL_DIR);
const mainSkillBytes = fs.statSync(path.join(SKILL_DIR, 'SKILL.md')).size;
if (mainSkillBytes > 4000) {
  throw new Error(`SKILL.md size budget exceeded (${mainSkillBytes} B > 4000 B): ${path.join(SKILL_DIR, 'SKILL.md')}`);
}
if (fs.existsSync(EXTRA_SKILLS_DIR)) {
  assertPureMarkdownDir(EXTRA_SKILLS_DIR);
  assertNoProprietaryCoreLeakage(EXTRA_SKILLS_DIR);
}

// 1B. Sync standalone-only skill (ZERO Core Harness CLI guide/refs!) into the Shareable Standalone OpenCode Multi-Agent Kit
function scrubSkillRefForZeroHarnessKit(relName, content) {
  let text = String(content || '');
  if (relName === 'standalone-manual-workflow.md') {
    text = text
      .replace(
        /# Standalone Manual Workflow \(Zero Harness Required\)/,
        '# Native CLI Remediation Workflow'
      )
      .replace(
        /Use this guide whenever `cyber-core-harness` \(`cli\.mjs`\) is \*\*not\*\* installed\./,
        'Execute every phase of the FOSS remediation methodology end-to-end using the built-in zero-dependency helpers (`scripts/lite-*.mjs`) and standard developer CLI tools (`git`, `rg`/`grep`, ecosystem build tools, `curl`, `sha256sum`, `tar`).'
      )
      .replace(
        /> \*\*Architecture-Parity vs\. Efficiency Trade-off:\*\*[\s\S]*?\n\n/,
        '> **Design Profile:** Runs sequentially per repository with zero external runtime dependencies, combining built-in zero-dependency Node.js CLI helpers (`scripts/lite-*.mjs`), `opencode.json` shell safety denies, SOTA polyglot build-speed flags, and strict agent verification across all 15 Architecture Principles.\n\n'
      )
      .replace(
        /When remediating multiple repositories in Standalone Mode \(without automated parallel orchestration\):/,
        'When remediating multiple repositories sequentially:'
      )
      .replace(/\(Standalone Portfolio Guidance\)/g, '(Multi-Repo Sequential Guidance)');
  } else if (relName === 'remediation-tracks-and-eol.md') {
    text = text.replace(
      /check the harness EOL catalog when attached, or query `https:\/\/endoflife\.date\/api\/<product>\.json` \/ vendor release schedules directly in Standalone Mode\./,
      'query `https://endoflife.date/api/<product>.json` or vendor release schedules directly before selecting a target version.'
    );
  } else if (relName === 'testing-principles-and-confidence.md') {
    text = text
      .replace(
        /Static boilerplate templates and canned scaffolds \(`--write-scaffold` \/ `action: "scaffold"`, or copy-pasted generic test skeletons\)/,
        'Static boilerplate templates and canned scaffolds (copy-pasted generic test skeletons)'
      )
      .replace(
        /automated via `cli\.mjs ci-gate` \(exiting `2` on regression\) when the Cyber Core Harness is installed, or manually verified in Standalone Mode per \[standalone-manual-workflow\.md\]\(standalone-manual-workflow\.md\)/,
        'verified via `scripts/lite-gate.mjs` and the checklist in [standalone-manual-workflow.md](standalone-manual-workflow.md)'
      );
  } else if (relName === 'hkma-governance-and-blast-radius.md') {
    text = text
      .replace(
        /\*\(Enforced out-of-band when the guardrail plugin & `cli\.mjs ci-gate` are installed; strictly self-enforced by the agent — plus `opencode\.json` shell denies where configured — in Standalone Mode\.\)\*/,
        '*(Enforced via `scripts/lite-gate.mjs`, `opencode.json` shell deny rules, and independent `@foss-review-summarizer` review.)*'
      )
      .replace(
        /\(verify via `sha256sum` in Standalone Mode\)/g,
        '(verify via `scripts/lite-gate.mjs verify-seal` or `sha256sum`)'
      )
      .replace(
        /Record audit trail of actions & guardrail checks \(`\.foss-remediator\/audit-log\.jsonl` when plugin is active, or explicit evidence log in Standalone Mode\)\./,
        'Record an explicit audit trail of remediation actions, build logs, and guardrail checks in the per-tier evidence reports.'
      );
  }
  return text;
}

function buildZeroHarnessStandaloneSkillMd() {
  return [
    '---',
    'name: foss-remediator',
    'description: Self-contained agentskills.io skill with zero-dependency Node.js CLI helpers for polyglot minimal-impact FOSS vulnerability remediation.',
    'cyber_task: foss-remediation',
    'version: 3.5.0',
    'guardrails: GR-001,GR-002,GR-003,GR-004,GR-005,GR-007,GR-008,GR-009,GR-010v2,STOP-003',
    '---',
    '',
    '# FOSS Vulnerability Remediator (OpenCode Skill + CLI Helpers)',
    '',
    'Self-contained `agentskills.io` skill (`SKILL.md` + `references/*.md` + 6 zero-dep `scripts/lite-*.mjs`; 0 plugins, 0 DB, 0 target-repo files).',
    '',
    'Run `scripts/lite-{scan,triage,remediate,gate,package,install}.mjs` + native CLIs (`git`, `rg`, `mvnw`/`npm`/`pytest`/`go`/`dotnet`/`cargo`) per [references/standalone-manual-workflow.md](references/standalone-manual-workflow.md) & `scripts/README.md`.',
    '',
    '## Core Principles',
    '',
    '1. **Computation First (`scripts/lite-*.mjs`):** Run `lite-scan.mjs` (batch), `lite-triage.mjs` (parallel multi-Nexus), `lite-remediate.mjs` (T1 bumper), `lite-gate.mjs` (`verify-all`/`mutate-check`) & `lite-package.mjs` (`export-tier`/`emit-vex`/`archive`) first; reserve LLM for Track D/E, retired-method fixes, context tests & OODA pivots.',
    '2. **IQ REST->CLM, Multi-Nexus & External Gate:** Read `Agent.md` (`GR-004`); IQ REST -> `clm-maven-plugin:evaluate` (`nexus-iq-cli` non-Maven) on fail/miss + live post-scan. Keep minor fixes in T1; Nexus=golden source (Confluence=SOP). `lite-triage.mjs` checks `>=90d` EOL (`GR-009`) + 72h cooldown (KEV bypass) & ONLY records external fix version+URL when internal latest misses advisory min (never apply).',
    '3. **Real Builds & OODA (`STOP-003`):** Branch `main`; run `verify-all` (sanitized env `GR-004`, `<2s` 403/401 abort, rolling timeout, `testsExecuted>=1`, zero skip flags `GR-003`); pivot `T1->T2->T3`; failed/0-test builds are never `prReady`.',
    '4. **Minimal Impact & N-Level Parents (`GR-005`):** `<=5` files, `<=150` lines (`check-blast`, tracked+untracked); resolve N-level `<parent>` closest-first (`lite-scan.mjs` + `~/.m2` + `help:effective-pom`, Rank-1 DM on opaque parents, never detach corporate POMs).',
    '5. **NEVER Static Test Templates (`GR-010v2`):** LLM-synthesize tests from `lite-scan.mjs` anatomy (`±12` lines, return bindings, endpoints, failure hints) & `P1`–`P12` with **6-tag comments**; verify via `audit-tests`, `mutate-check` (`P12`) & `seal`.',
    '6. **3-Tier Delivery (`/workspace/{repoSlug}`):** Run `export-tier` (`T1`, `T2=T1+D`, `T3=T1` only, no `T2`, table `PR_DESCRIPTION.md`, `--gate-json`, guide & `manifest.sha256`), `emit-vex` & `archive` (pure-Node fallback).',
    '',
    '## 6-Phase Workflow',
    '',
    '| Phase | Script + Native Actions | Outcome |',
    '| --- | --- | --- |',
    '| **0 — Pre-Flight** | Toolchain, branch `main`, `Agent.md`, `lite-scan.mjs`. | Clean branch + parent map. |',
    '| **1 — Triage** | `help:effective-pom` + IQ REST/CLM + `lite-triage.mjs` + `lite-scan.mjs --triage-json`. | SSVC Tracks A–E & URLs. |',
    '| **1.5 — Tests** | Feed `lite-scan.mjs` anatomy + failure hints; author `P1`–`P12` + 6 tags. | Context tests (`GR-010v2`). |',
    '| **2 — Lock** | `lite-gate.mjs audit-tests` + `mutate-check` (`P12`) + `seal`. | Sealed baseline (`GR-001/002`). |',
    '| **3–4 — Verify** | `lite-remediate.mjs` (T1) + LLM (T2/T3) + `verify-all` + rescan. | `CI-GATE-01`..`09` (`STOP-003`). |',
    '| **5 — Deliver** | `lite-package.mjs emit-vex` + `export-tier` + `archive` + brief. | PR bundles + HITL stop. |',
    '',
    '## References',
    '',
    '- [references/standalone-manual-workflow.md](references/standalone-manual-workflow.md) — Step-by-step CLI recipes across all 6 phases.',
    '- [references/remediation-tracks-and-eol.md](references/remediation-tracks-and-eol.md) — 5-track matrix, 3-tier isolation & `>=3m` EOL rule.',
    '- [references/testing-principles-and-confidence.md](references/testing-principles-and-confidence.md) — Zero Static Templates (`GR-010v2`), `P1`–`P12` & 6-tag comments.',
    '- [references/hkma-governance-and-blast-radius.md](references/hkma-governance-and-blast-radius.md) — HKMA TM-G-1/C-RAF, blast score & `GR-001`..`STOP-003`.',
    ''
  ].join('\n');
}

function syncZeroHarnessSkillIntoOpenCodeKit(skillSrcDir, kitSkillDstDir) {
  const dstRefsDir = path.join(kitSkillDstDir, 'references');
  fs.mkdirSync(dstRefsDir, { recursive: true });
  writeFileSafe(path.join(kitSkillDstDir, 'SKILL.md'), buildZeroHarnessStandaloneSkillMd());

  const keepRefs = new Set([
    'standalone-manual-workflow.md',
    'remediation-tracks-and-eol.md',
    'testing-principles-and-confidence.md',
    'hkma-governance-and-blast-radius.md'
  ]);
  const srcRefsDir = path.join(skillSrcDir, 'references');
  for (const name of keepRefs) {
    const srcPath = path.join(srcRefsDir, name);
    if (!fs.existsSync(srcPath)) continue;
    const raw = fs.readFileSync(srcPath, 'utf8');
    writeFileSafe(path.join(dstRefsDir, name), scrubSkillRefForZeroHarnessKit(name, raw));
  }
  // Remove any excluded files (including cli-and-portfolio-guide.md!)
  for (const existing of fs.readdirSync(dstRefsDir, { withFileTypes: true })) {
    if (!keepRefs.has(existing.name)) {
      fs.rmSync(path.join(dstRefsDir, existing.name), { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
  }
}

if (fs.existsSync(OPENCODE_KIT_DIR)) {
  const kitSkillDir = path.join(OPENCODE_KIT_DIR, '.opencode', 'skills', 'foss-remediator');
  syncZeroHarnessSkillIntoOpenCodeKit(SKILL_DIR, kitSkillDir);
  const kitSkillBytes = fs.statSync(path.join(kitSkillDir, 'SKILL.md')).size;
  if (kitSkillBytes > 4000) {
    throw new Error(`Standalone OpenCode kit SKILL.md size budget exceeded (${kitSkillBytes} B > 4000 B)`);
  }
  assertStandaloneOpenCodeKitSafe(OPENCODE_KIT_DIR);
}

// 2. Private Core Cyber Harness Package (packages/cyber-core-harness/)
fs.mkdirSync(CORE_HARNESS_DIR, { recursive: true });
copyCleanDir(path.join(ROOT, 'harness'), path.join(CORE_HARNESS_DIR, 'harness'), { exclude: HARNESS_EXCLUDES });
copyCleanDir(path.join(ROOT, 'adapters'), path.join(CORE_HARNESS_DIR, 'adapters'), { exclude: ADAPTER_EXCLUDES });
if (fs.existsSync(path.join(ROOT, 'evals'))) {
  copyCleanDir(path.join(ROOT, 'evals'), path.join(CORE_HARNESS_DIR, 'evals'), { exclude: ADAPTER_EXCLUDES });
}
assertCoreIntelligencePresent(CORE_HARNESS_DIR);
writeFileSafe(
  path.join(CORE_HARNESS_DIR, 'package.json'),
  JSON.stringify(
    {
      name: '@hkbank/cyber-core-harness',
      version: '4.1.0',
      private: true,
      license: 'UNLICENSED',
      type: 'module',
      description:
        'Private proprietary Cyber Core Harness (Operational Cyber Ontology + Delta-Edge Knowledge Graph intelligence engine, 5-lane pipelined DAG scheduler, build-time Sonatype IQ discovery, SQLite WAL daily ledger, cross-agent query MCP) equipped by external thin pure-Markdown cyber skills.',
      proprietaryCoreModules: REQUIRED_CORE_INTELLIGENCE_FILES,
      bin: {
        'cyber-harness': './cli.mjs',
        'cyber-harness-mcp': './mcp-server.mjs'
      }
    },
    null,
    2
  ) + '\n'
);
writeFileSafe(
  path.join(CORE_HARNESS_DIR, 'CORE_BOUNDARY_MANIFEST.json'),
  JSON.stringify(
    {
      schemaVersion: '1.0.0',
      classification: 'PROPRIETARY_CORE_ONLY',
      proprietaryCore: {
        packageName: '@hkbank/cyber-core-harness',
        private: true,
        license: 'UNLICENSED',
        intelligenceNamespace: 'harness/core/intelligence/',
        modules: REQUIRED_CORE_INTELLIGENCE_FILES
      },
      shareableThinSkills: {
        pureMarkdownOnly: true,
        proprietaryCoreLeakageChecked: true,
        packages: ['packages/foss-remediator-skill', 'packages/skills/secret-hygiene-skill']
      },
      shareableStandaloneKits: {
        zeroHarnessCode: true,
        degradedLiteScriptsOnly: true,
        proprietaryCoreLeakageChecked: true,
        packages: ['packages/foss-remediator-opencode-kit']
      }
    },
    null,
    2
  ) + '\n'
);
writeFileSafe(
  path.join(CORE_HARNESS_DIR, 'cli.mjs'),
  "#!/usr/bin/env node\nimport './harness/cli.mjs';\n"
);
writeFileSafe(
  path.join(CORE_HARNESS_DIR, 'mcp-server.mjs'),
  "#!/usr/bin/env node\nimport './harness/mcp-server.mjs';\n"
);

// 3. OpenCode v2.5+ Plugin (packages/opencode-foss-guardrail/)
copyCleanDir(path.join(ROOT, 'harness'), path.join(PLUGIN_V2_DIR, 'vendor', 'harness'), { exclude: HARNESS_EXCLUDES });
copyCleanDir(path.join(ROOT, 'adapters'), path.join(PLUGIN_V2_DIR, 'vendor', 'adapters'), { exclude: ADAPTER_EXCLUDES });
copyCleanDir(path.join(ROOT, '.opencode', 'commands'), path.join(PLUGIN_V2_DIR, 'commands'));
copyCleanDir(path.join(ROOT, '.opencode', 'agents'), path.join(PLUGIN_V2_DIR, 'agents'));

const pluginSrc = fs.readFileSync(path.join(ROOT, '.opencode', 'plugins', 'foss-guardrail.ts'), 'utf8');
const bundledPluginSrc = pluginSrc.replace(/\.\.\/\.\.\/harness\//g, '../vendor/harness/');
if (bundledPluginSrc.includes('../../harness/')) {
  throw new Error('Failed to rewrite all ../../harness/ imports in bundled v2 plugin');
}
fs.mkdirSync(path.join(PLUGIN_V2_DIR, 'plugins'), { recursive: true });
writeFileSafe(path.join(PLUGIN_V2_DIR, 'plugins', 'foss-guardrail.ts'), bundledPluginSrc);

// 4. OpenCode v1.19.x Plugin (packages/opencode-v1-foss-guardrail/)
copyCleanDir(path.join(ROOT, 'harness'), path.join(PLUGIN_V1_DIR, 'vendor', 'harness'), { exclude: HARNESS_EXCLUDES });
copyCleanDir(path.join(ROOT, 'adapters'), path.join(PLUGIN_V1_DIR, 'vendor', 'adapters'), { exclude: ADAPTER_EXCLUDES });
copyCleanDir(path.join(ROOT, '.opencode', 'commands'), path.join(PLUGIN_V1_DIR, 'commands'));
copyCleanDir(path.join(ROOT, '.opencode', 'agents'), path.join(PLUGIN_V1_DIR, 'agents'));

// 5. VS Code GitHub Copilot Package (packages/vscode-copilot-foss-remediator/)
// Strictly marked private:true because it vendors proprietary harness/core/intelligence/
copyCleanDir(path.join(ROOT, 'harness'), path.join(COPILOT_DIR, 'vendor', 'harness'), { exclude: HARNESS_EXCLUDES });
copyCleanDir(path.join(ROOT, 'adapters'), path.join(COPILOT_DIR, 'vendor', 'adapters'), { exclude: ADAPTER_EXCLUDES });
writeFileSafe(
  path.join(COPILOT_DIR, 'package.json'),
  JSON.stringify(
    {
      name: '@hkbank/vscode-copilot-foss-remediator',
      version: '4.1.0',
      private: true,
      license: 'UNLICENSED',
      type: 'module',
      description:
        'Private VS Code GitHub Copilot integration (MCP Server + Pre/Post Hooks + Agents + Prompts) bundling the proprietary Cyber Core Harness.'
    },
    null,
    2
  ) + '\n'
);

// Auto-sync canonical OpenCode specialist agents into Copilot .github/agents/*.agent.md so
// VS Code Copilot never lags behind OpenCode's 5-agent roster!
function syncCopilotSpecialistAgents() {
  const copilotAgentsDir = path.join(COPILOT_DIR, '.github', 'agents');
  fs.mkdirSync(copilotAgentsDir, { recursive: true });
  const specialistNames = [
    'foss-remediation-architect',
    'foss-test-architect',
    'foss-remediator'
  ];
  const synced = [];
  for (const agentName of specialistNames) {
    const srcPath = path.join(ROOT, '.opencode', 'agents', `${agentName}.md`);
    if (!fs.existsSync(srcPath)) continue;
    const raw = fs.readFileSync(srcPath, 'utf8');
    const fmMatch = raw.match(/^---\r?\n([\s\S]*?)\r?\n---\r?\n([\s\S]*)$/);
    let description = `FOSS Remediator specialist agent (${agentName}).`;
    let body = raw;
    if (fmMatch) {
      const descLine = fmMatch[1].match(/^description:\s*(.+)$/m);
      if (descLine) description = descLine[1].trim().replace(/^["']|["']$/g, '');
      body = fmMatch[2].trim();
    }
    const safeDesc = description.replace(/"/g, '\\"');
    const copilotMd = [
      '---',
      `name: ${agentName}`,
      `description: "${safeDesc}"`,
      '---',
      '',
      `<!-- Auto-generated from .opencode/agents/${agentName}.md by scripts/build-packages.mjs -->`,
      '',
      body,
      ''
    ].join('\n');
    const dstPath = path.join(copilotAgentsDir, `${agentName}.agent.md`);
    writeFileSafe(dstPath, copilotMd);
    synced.push(`${agentName}.agent.md`);
  }
  return synced;
}
const syncedCopilotAgents = syncCopilotSpecialistAgents();

console.log(
  JSON.stringify(
    {
      built: true,
      pureMarkdownSkills: [SKILL_DIR, path.join(EXTRA_SKILLS_DIR, 'secret-hygiene-skill')],
      standaloneOpenCodeKit: OPENCODE_KIT_DIR,
      coreHarnessPackage: CORE_HARNESS_DIR,
      skillPackage: SKILL_DIR,
      pluginV2Package: PLUGIN_V2_DIR,
      pluginV1Package: PLUGIN_V1_DIR,
      vscodeCopilotPackage: COPILOT_DIR,
      syncedCopilotAgents
    },
    null,
    2
  )
);
