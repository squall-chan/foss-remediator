#!/usr/bin/env node
/**
 * Builds all distribution packages with STRICT SEPARATION between:
 *
 *  [EXTERNAL / SHAREABLE — ZERO PROPRIETARY JS CODE / ZERO PRIVATE CORE IP]
 *   1. packages/foss-remediator-skill/              (Dual-Mode Pure-Markdown agentskills.io Skill: SKILL.md + references/*.md ONLY)
 *   2. packages/foss-remediator-opencode-kit/       (Standalone Zero-Harness OpenCode Multi-Agent + Skill Kit: .opencode/ Markdown + opencode.json ONLY)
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
        '# Standalone Manual Workflow (Native CLI Tools)'
      )
      .replace(
        /Use this guide whenever `cyber-core-harness` \(`cli\.mjs`\) is \*\*not\*\* installed\./,
        'Execute every phase of the FOSS remediation methodology end-to-end using standard developer CLI tools (`git`, `rg`/`grep`, ecosystem build tools, `curl`, `sha256sum`, `tar`).'
      );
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
        'verified manually before merge per [standalone-manual-workflow.md](standalone-manual-workflow.md)'
      );
  } else if (relName === 'hkma-governance-and-blast-radius.md') {
    text = text
      .replace(
        /\*\(Enforced out-of-band when the guardrail plugin & `cli\.mjs ci-gate` are installed; strictly self-enforced by the agent — plus `opencode\.json` shell denies where configured — in Standalone Mode\.\)\*/,
        '*(Strictly enforced by agent discipline and `opencode.json` shell deny rules in this standalone kit.)*'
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
    'description: Standalone pure-Markdown agentskills.io skill for polyglot minimal-impact FOSS vulnerability remediation using native repository and build CLI tools.',
    'cyber_task: foss-remediation',
    'version: 3.3.0',
    'guardrails: GR-001,GR-002,GR-003,GR-004,GR-005,GR-007,GR-008,GR-009,GR-010v2,STOP-003',
    '---',
    '',
    '# FOSS Vulnerability Remediator (Standalone Pure-Markdown Skill)',
    '',
    'Pure Markdown (`SKILL.md` + `references/*.md` — 0 code, 0 external runtime dependencies) per `agentskills.io`; 0 files added to target repos.',
    '',
    'Run every phase with native CLI tools (`git`, `rg`/`grep`, `mvn`/`gradle`/`npm`/`pytest`/`go`/`dotnet`/`cargo`, `curl`, `sha256sum`, `tar`) per [references/standalone-manual-workflow.md](references/standalone-manual-workflow.md).',
    '',
    '## Core Principles',
    '',
    '1. **Native Tools First, LLM Where It Counts:** Use native build/tree/search tools for discovery & builds; focus LLM reasoning on Track D/E migrations, retired-method fixes, context tests & OODA pivots.',
    '2. **IQ REST->CLM Fallback, Nexus & External Fix URL:** Read `Agent.md` for IQ/Nexus URLs; query IQ REST first, falling back to `clm-maven-plugin:evaluate` (`nexus-iq-cli` non-Maven) on fail/miss. Keep minor fixes in Tier 1; Nexus is golden source (Confluence=SOP). Only if no internal fix exists, best-effort find & record external fix version + URL from reliable sources (record-only, never apply to manifests/code).',
    '3. **Real Builds, Generous Timeouts & OODA (`STOP-003`):** Branch `main`; allow `15–30m+`; pivot (`Tier 1 -> Tier 2 -> Tier 3`); static-only/failed builds are never `prReady`.',
    '4. **Minimal Impact, Multi-Level Parents & EOL (`GR-005`, `GR-009`):** `<= 5` non-test files, `<= 150` lines; reject `< 3m` EOL; resolve multi-level Maven `<parent>` closest-first (Rank-1 DM on opaque/unresolved parents).',
    '5. **NEVER Static Test Templates (`GR-010v2`):** LLM-synthesize tests from `±12`-line call sites, return usage, CVE/failure modes, retired methods & `P1`–`P12` with **6-tag comments**.',
    '6. **3-Tier PR Delivery (`/workspace/{repoSlug}`):** Emit `tier-1-quick-wins/`, `tier-2-track-d-major/` (`T1+D`), `tier-3-track-e-nofix-eol/` (`T1` only, no `T2`), outside reports, per-tier logs, CVE tables & archive cleanup.',
    '',
    '## 6-Phase Native Workflow',
    '',
    '| Phase | Native Actions | Outcome |',
    '| --- | --- | --- |',
    '| **0 — Pre-Flight** | Check toolchain, branch from `main`, read `Agent.md`. | Clean isolated remediation branch. |',
    '| **1 — Triage** | Dep tree + `rg` reachability + IQ/OSV/EOL (`>=3m`). | Route Tracks A (VEX), B (removal), C (minor), D (major), E (no-fix). |',
    '| **1.5 — Tests** | Read `±12` lines + return usage; author `P1`–`P12` tests + 6 tags. | Context-backed behavioral tests (`GR-010v2`). |',
    '| **2 — Lock** | Pass baseline tests + manual `P12` mutant kill/revert; `sha256sum`. | Sealed baseline tests (`GR-001`, `GR-002`). |',
    '| **3–4 — Verify** | Checkpoint, minimal/retired fix, real build, exploit proof, rescan. | 5-oracle verified build (`STOP-003`, `GR-005`). |',
    '| **5 — Deliver** | Assemble `/workspace/{repoSlug}` 3-tier bundles + MD/CSV + archive. | PR-ready 3-tier bundles + HITL review stop. |',
    '',
    '## References',
    '',
    '- [references/standalone-manual-workflow.md](references/standalone-manual-workflow.md) — Step-by-step native CLI recipes across all 6 phases.',
    '- [references/remediation-tracks-and-eol.md](references/remediation-tracks-and-eol.md) — 5-track matrix, 3-tier isolation, and `>= 3m` EOL rule.',
    '- [references/testing-principles-and-confidence.md](references/testing-principles-and-confidence.md) — Zero Static Templates (`GR-010v2`), `P1`–`P12`, and 6-tag developer comments.',
    '- [references/hkma-governance-and-blast-radius.md](references/hkma-governance-and-blast-radius.md) — HKMA TM-G-1/C-RAF, blast score, and `GR-001`..`GR-010v2` + `STOP-003`.',
    ''
  ].join('\n');
}

function syncZeroHarnessSkillIntoOpenCodeKit(skillSrcDir, kitSkillDstDir) {
  const dstRefsDir = path.join(kitSkillDstDir, 'references');
  fs.mkdirSync(dstRefsDir, { recursive: true });
  fs.writeFileSync(path.join(kitSkillDstDir, 'SKILL.md'), buildZeroHarnessStandaloneSkillMd(), 'utf8');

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
    fs.writeFileSync(path.join(dstRefsDir, name), scrubSkillRefForZeroHarnessKit(name, raw), 'utf8');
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
fs.writeFileSync(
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
  ) + '\n',
  'utf8'
);
fs.writeFileSync(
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
        proprietaryCoreLeakageChecked: true,
        packages: ['packages/foss-remediator-opencode-kit']
      }
    },
    null,
    2
  ) + '\n',
  'utf8'
);
fs.writeFileSync(
  path.join(CORE_HARNESS_DIR, 'cli.mjs'),
  "#!/usr/bin/env node\nimport './harness/cli.mjs';\n",
  'utf8'
);
fs.writeFileSync(
  path.join(CORE_HARNESS_DIR, 'mcp-server.mjs'),
  "#!/usr/bin/env node\nimport './harness/mcp-server.mjs';\n",
  'utf8'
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
fs.writeFileSync(path.join(PLUGIN_V2_DIR, 'plugins', 'foss-guardrail.ts'), bundledPluginSrc, 'utf8');

// 4. OpenCode v1.19.x Plugin (packages/opencode-v1-foss-guardrail/)
copyCleanDir(path.join(ROOT, 'harness'), path.join(PLUGIN_V1_DIR, 'vendor', 'harness'), { exclude: HARNESS_EXCLUDES });
copyCleanDir(path.join(ROOT, 'adapters'), path.join(PLUGIN_V1_DIR, 'vendor', 'adapters'), { exclude: ADAPTER_EXCLUDES });
copyCleanDir(path.join(ROOT, '.opencode', 'commands'), path.join(PLUGIN_V1_DIR, 'commands'));
copyCleanDir(path.join(ROOT, '.opencode', 'agents'), path.join(PLUGIN_V1_DIR, 'agents'));

// 5. VS Code GitHub Copilot Package (packages/vscode-copilot-foss-remediator/)
// Strictly marked private:true because it vendors proprietary harness/core/intelligence/
copyCleanDir(path.join(ROOT, 'harness'), path.join(COPILOT_DIR, 'vendor', 'harness'), { exclude: HARNESS_EXCLUDES });
copyCleanDir(path.join(ROOT, 'adapters'), path.join(COPILOT_DIR, 'vendor', 'adapters'), { exclude: ADAPTER_EXCLUDES });
fs.writeFileSync(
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
  ) + '\n',
  'utf8'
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
    fs.writeFileSync(dstPath, copilotMd, 'utf8');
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
