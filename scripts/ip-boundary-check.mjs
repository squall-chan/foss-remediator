import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

/**
 * Proprietary Core Intelligence (Operational Cyber Ontology + Delta-Edge Knowledge Graph +
 * Dual-Loop Trajectory Memory & Bounded RSI) leakage signatures. External shareable thin skills
 * (`packages/foss-remediator-skill/`, `packages/skills/*`) MUST NEVER contain any of these
 * proprietary identifiers, schemas, algorithms, data filenames, or internal CLI/MCP subcommands.
 */
export const PROPRIETARY_CORE_LEAK_PATTERNS = [
  {
    id: 'PROP-MODULE',
    re: /\b(?:cyber-ontology|analysis-store|graph-advisor|ontology-bootstrap|memory-store|memory-sanitizer|memory-consolidator|rsi-evolver|rsi-overlay-loader|sqlite-optimizer|core\/intelligence)\b/i
  },
  { id: 'PROP-DATA', re: /\b(?:ontology-core\.json|ontology-certified\.json|ontology-bootstrap-draft\.json|regulatory-packs\.json)\b/i },
  {
    id: 'PROP-ONTOLOGY-CMD',
    re: /\bontology[\s-]+(?:bootstrap|certify|check-drift|schema|validate)\b/i
  },
  {
    id: 'PROP-GRAPH-CMD',
    re: /\b(?:bom-leverage|blast-graph|toxic-combos|canary-plan|endpoint-exposure|simulate-upgrade|regulatory-posture|search-knowledge|agent-context|method-exposure|analysis-search|pass-history|memory-stats|strategy-leaderboard|db-health)\b/i
  },
  {
    id: 'PROP-SCHEMA-TABLE',
    re: /\b(?:graph_nodes|graph_edges_current|graph_edge_history|ontology_class_closure|entity_aliases|knowledge_fts|analysis_call_sites|analysis_remediation_passes|v_agent_architect_context|v_org_library_method_exposure|parent_bom_cohorts|v_parent_bom_fleet_leverage|memory_trajectories|memory_strategies|memory_repo_profiles|memory_bandit_stats|rsi_evolution_runs|task_latest_snapshots)\b/i
  },
  {
    id: 'PROP-CONCEPT',
    re: /\b(?:delta-edge|shacl-lite|ONT-C(?:0[1-9]|10)|HighRiskRuntimeWeakness|ApprovedReplacementLibrary|VerifiedPlaybook|D3FEND)\b/i
  }
];

export const REQUIRED_CORE_INTELLIGENCE_FILES = [
  'harness/core/intelligence/index.mjs',
  'harness/core/intelligence/cyber-ontology.mjs',
  'harness/core/intelligence/analysis-store.mjs',
  'harness/core/intelligence/graph-advisor.mjs',
  'harness/core/intelligence/ontology-bootstrap.mjs',
  'harness/core/intelligence/data/ontology-core.json',
  'harness/core/intelligence/data/regulatory-packs.json'
];

export function assertPureMarkdownDir(dir) {
  const forbidden = [];
  const walk = (d) => {
    if (!fs.existsSync(d)) return;
    for (const entry of fs.readdirSync(d, { withFileTypes: true })) {
      const full = path.join(d, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (/\.(mjs|cjs|js|ts|py|sh|ps1|json|sqlite|db)$/i.test(entry.name)) {
        forbidden.push(path.relative(dir, full));
      }
    }
  };
  walk(dir);
  if (forbidden.length > 0) {
    throw new Error(
      `External thin skill directory ${dir} must contain ONLY pure Markdown (ZERO code/data files); found: ${forbidden.join(', ')}`
    );
  }
}

export function scanDirectoryForProprietaryLeakage(dir) {
  const violations = [];
  const walk = (d) => {
    if (!fs.existsSync(d)) return;
    for (const entry of fs.readdirSync(d, { withFileTypes: true })) {
      const full = path.join(d, entry.name);
      if (entry.isDirectory()) {
        walk(full);
      } else if (entry.isFile()) {
        const rel = path.relative(dir, full).replace(/\\/g, '/');
        const content = fs.readFileSync(full, 'utf8');
        const lines = content.split(/\r?\n/);
        for (let i = 0; i < lines.length; i++) {
          for (const rule of PROPRIETARY_CORE_LEAK_PATTERNS) {
            const m = lines[i].match(rule.re);
            if (m) {
              violations.push({
                file: rel,
                line: i + 1,
                ruleId: rule.id,
                match: m[0]
              });
            }
          }
        }
      }
    }
  };
  walk(dir);
  return violations;
}

export function assertNoProprietaryCoreLeakage(dir) {
  const violations = scanDirectoryForProprietaryLeakage(dir);
  if (violations.length > 0) {
    const summary = violations.map((v) => `${v.file}:${v.line} [${v.ruleId}] "${v.match}"`).join('; ');
    throw new Error(
      `PROPRIETARY CORE IP LEAK BLOCKED in external thin skill directory ${dir}: ${summary}`
    );
  }
}

export function assertCoreIntelligencePresent(coreHarnessDir) {
  const missing = REQUIRED_CORE_INTELLIGENCE_FILES.filter(
    (rel) => !fs.existsSync(path.join(coreHarnessDir, rel))
  );
  if (missing.length > 0) {
    throw new Error(
      `Proprietary Core Intelligence files missing from ${coreHarnessDir}: ${missing.join(', ')}`
    );
  }
}

const STANDALONE_FORBIDDEN_CODE_RE = /\.(mjs|cjs|js|ts|py|sh|ps1|sqlite|db)$/i;
const ALLOWED_KIT_LITE_SCRIPT_RE = /^\.opencode\/skills\/foss-remediator\/scripts\/lite-[a-z0-9-]+\.mjs$/;
const STANDALONE_HARD_COUPLING_PATTERNS = [
  { id: 'KIT-HARNESS-IMPORT', re: /\.\.\/\.\.\/harness\//i },
  { id: 'KIT-HARNESS-CLI', re: /\bnode\s+harness\//i },
  { id: 'KIT-CORE-CLI-FILE', re: /\bcli-and-portfolio-guide\.md\b/i },
  { id: 'KIT-CORE-CLI-REF', re: /\b(?:cyber-core-harness|opencode-foss-guardrail|cli\.mjs)\b/i },
  { id: 'KIT-ADAPTER-PATH', re: /\badapters\/<ecosystem>/i },
  { id: 'KIT-ORG-SCOPE', re: /@hkbank\//i }
];
const STANDALONE_LITE_SCRIPT_PRIVATE_API_PATTERNS = [
  { id: 'KIT-LITE-NO-SQLITE', re: /\b(?:node:sqlite|better-sqlite3|DatabaseSync|foss-ledger\.sqlite|code-graph\.sqlite)\b/i },
  {
    id: 'KIT-LITE-NO-PRIVATE-ENGINE',
    re: /\b(?:portfolio-scheduler|portfolio-orchestrator|cyber-core|mcp-server|executive-dashboard|excel-exporter|opencode-v1-wakeup|maven-bom-resolver|tiered-pr-packager|dynamic-remediation-loop|build-failure-recovery|scheduler-watchdog|memory-store|memory-sanitizer|memory-consolidator|rsi-evolver|sqlite-optimizer)\b/i
  }
];
const STANDALONE_MCP_TOOL_PATTERNS = [
  {
    id: 'KIT-HARNESS-MCP-TOOL',
    re: /\bfoss_(?:sca|repo_map|test_gen|golden_master|state|audit|impact|query|agent_context|vex)\b/i
  },
  {
    id: 'KIT-LEGACY-MCP-TOOL',
    re: /\bfoss-(?:sca|repo-map|test-gen|golden-master|state|audit|impact|vex)\b/i
  }
];

/**
 * Validates that a shareable standalone OpenCode multi-agent + skill kit
 * (e.g., packages/foss-remediator-opencode-kit/) is 100% carve-out-ready WITHOUT
 * the private Cyber Core Harness:
 *   - ZERO plugins, ZERO databases, ZERO code files outside `.opencode/skills/foss-remediator/scripts/lite-*.mjs`
 *   - Degraded lite scripts MUST be pure zero-dependency Node.js (`node:*` / `./lite-*.mjs` imports only),
 *     stateless (NO SQLite, NO fleet scheduler/watchdog/dashboard/Excel/ontology/graph engines)
 *   - ZERO proprietary Graph/Ontology IP leakage
 *   - ZERO internal org scope branding (@hkbank/)
 *   - ZERO hard harness paths or nonexistent foss_* MCP tool requirements in agents/commands/instructions
 *   - Valid opencode.json with mandatory safety shell denies
 *   - ZERO deadlocked read-only agents (no tools: allowlist restricted to missing foss_* tools)
 */
export function scanStandaloneOpenCodeKit(kitDir) {
  const issues = [];
  if (!fs.existsSync(kitDir)) {
    return [{ file: '.', line: 0, ruleId: 'KIT-MISSING', match: kitDir }];
  }

  // 1. Proprietary core IP leakage check across entire kit
  for (const leak of scanDirectoryForProprietaryLeakage(kitDir)) {
    issues.push(leak);
  }

  // 2. File-type & directory structure checks (NO plugins/, NO code/sqlite files)
  if (fs.existsSync(path.join(kitDir, '.opencode', 'plugins'))) {
    issues.push({
      file: '.opencode/plugins',
      line: 0,
      ruleId: 'KIT-PLUGIN-FORBIDDEN',
      match: '.opencode/plugins'
    });
  }

  const walk = (d) => {
    for (const entry of fs.readdirSync(d, { withFileTypes: true })) {
      const full = path.join(d, entry.name);
      const rel = path.relative(kitDir, full).replace(/\\/g, '/');
      if (entry.isDirectory()) {
        walk(full);
        continue;
      }
      const isAllowedLiteScript = ALLOWED_KIT_LITE_SCRIPT_RE.test(rel);
      if (STANDALONE_FORBIDDEN_CODE_RE.test(entry.name) && !isAllowedLiteScript) {
        issues.push({ file: rel, line: 0, ruleId: 'KIT-CODE-FORBIDDEN', match: entry.name });
        continue;
      }
      if (entry.name.toLowerCase() === 'cli-and-portfolio-guide.md') {
        issues.push({ file: rel, line: 0, ruleId: 'KIT-CORE-CLI-FILE', match: entry.name });
        continue;
      }
      if (entry.name.endsWith('.json') && rel !== 'opencode.json') {
        issues.push({ file: rel, line: 0, ruleId: 'KIT-EXTRA-JSON-FORBIDDEN', match: rel });
        continue;
      }

      const content = fs.readFileSync(full, 'utf8');
      const lines = content.split(/\r?\n/);
      const isOperationalSurface =
        rel === 'opencode.json' ||
        rel === '.opencode/OPENCODE_INSTRUCTIONS.md' ||
        rel.startsWith('.opencode/agents/') ||
        rel.startsWith('.opencode/commands/') ||
        isAllowedLiteScript;

      for (let i = 0; i < lines.length; i++) {
        for (const rule of STANDALONE_HARD_COUPLING_PATTERNS) {
          const m = lines[i].match(rule.re);
          if (m) issues.push({ file: rel, line: i + 1, ruleId: rule.id, match: m[0] });
        }
        if (isOperationalSurface) {
          for (const rule of STANDALONE_MCP_TOOL_PATTERNS) {
            const m = lines[i].match(rule.re);
            if (m) issues.push({ file: rel, line: i + 1, ruleId: rule.id, match: m[0] });
          }
        }
        if (isAllowedLiteScript) {
          for (const rule of STANDALONE_LITE_SCRIPT_PRIVATE_API_PATTERNS) {
            const m = lines[i].match(rule.re);
            if (m) issues.push({ file: rel, line: i + 1, ruleId: rule.id, match: m[0] });
          }
          // Enforce zero third-party deps & zero parent-directory escape imports in lite scripts
          const impMatch = lines[i].match(/^\s*import\s+(?:[\s\S]*?\s+from\s+)?['"]([^'"]+)['"]/);
          if (impMatch) {
            const spec = impMatch[1];
            const isNodeBuiltin = spec.startsWith('node:');
            const isSiblingLite = /^\.\/lite-[a-z0-9-]+\.mjs$/.test(spec);
            if (!isNodeBuiltin && !isSiblingLite) {
              issues.push({ file: rel, line: i + 1, ruleId: 'KIT-LITE-FORBIDDEN-IMPORT', match: spec });
            }
          }
        }
      }

      // Agent-specific anti-deadlock check
      if (rel.startsWith('.opencode/agents/') && rel.endsWith('.md')) {
        const fmMatch = content.match(/^---\r?\n([\s\S]*?)\r?\n---/);
        if (!fmMatch) {
          issues.push({ file: rel, line: 1, ruleId: 'KIT-AGENT-NO-FRONTMATTER', match: rel });
        } else {
          const fm = fmMatch[1];
          if (/^tools:\s*$/m.test(fm) && /foss_/i.test(fm)) {
            issues.push({ file: rel, line: 1, ruleId: 'KIT-AGENT-DEADLOCK-TOOLS', match: 'tools: foss_*' });
          }
          if (/edit:\s*deny/i.test(fm) && /"\*":\s*deny/i.test(fm) && !/:\s*allow/i.test(fm)) {
            issues.push({ file: rel, line: 1, ruleId: 'KIT-AGENT-DEADLOCK-BASH', match: 'bash: "*": deny without allow' });
          }
        }
      }
    }
  };
  walk(kitDir);

  // 3. Validate root opencode.json
  const ocJsonPath = path.join(kitDir, 'opencode.json');
  if (!fs.existsSync(ocJsonPath)) {
    issues.push({ file: 'opencode.json', line: 0, ruleId: 'KIT-MISSING-OPENCODE-JSON', match: 'opencode.json' });
  } else {
    try {
      const cfg = JSON.parse(fs.readFileSync(ocJsonPath, 'utf8'));
      if (!cfg.default_agent) {
        issues.push({ file: 'opencode.json', line: 1, ruleId: 'KIT-NO-DEFAULT-AGENT', match: 'default_agent' });
      }
      const perms = Array.isArray(cfg.permissions) ? cfg.permissions : [];
      const hasDeny = (needle) =>
        perms.some((p) => p.effect === 'deny' && String(p.resource || '').includes(needle));
      for (const reqDeny of ['-DskipTests', '--no-verify', 'git push --force']) {
        if (!hasDeny(reqDeny)) {
          issues.push({ file: 'opencode.json', line: 1, ruleId: 'KIT-MISSING-SAFETY-DENY', match: reqDeny });
        }
      }
      for (const instrRel of Array.isArray(cfg.instructions) ? cfg.instructions : []) {
        if (!fs.existsSync(path.join(kitDir, instrRel))) {
          issues.push({ file: 'opencode.json', line: 1, ruleId: 'KIT-BROKEN-INSTRUCTION-PATH', match: instrRel });
        }
      }
    } catch (err) {
      issues.push({ file: 'opencode.json', line: 1, ruleId: 'KIT-INVALID-JSON', match: String(err.message) });
    }
  }

  return issues;
}

export function assertStandaloneOpenCodeKitSafe(kitDir) {
  const issues = scanStandaloneOpenCodeKit(kitDir);
  if (issues.length > 0) {
    const summary = issues.map((v) => `${v.file}:${v.line} [${v.ruleId}] "${v.match}"`).join('; ');
    throw new Error(`STANDALONE OPENCODE KIT VALIDATION FAILED in ${kitDir}: ${summary}`);
  }
}

// CLI Entrypoint: running `node scripts/ip-boundary-check.mjs` executes full IP boundary verification!
if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))) {
  const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  const skillDir = path.join(rootDir, 'packages', 'foss-remediator-skill');
  const extraSkillsDir = path.join(rootDir, 'packages', 'skills');
  const kitDir = path.join(rootDir, 'packages', 'foss-remediator-opencode-kit');
  const coreDir = path.join(rootDir, 'packages', 'cyber-core-harness');

  assertPureMarkdownDir(skillDir);
  assertNoProprietaryCoreLeakage(skillDir);
  if (fs.existsSync(extraSkillsDir)) {
    assertPureMarkdownDir(extraSkillsDir);
    assertNoProprietaryCoreLeakage(extraSkillsDir);
  }
  assertStandaloneOpenCodeKitSafe(kitDir);
  if (fs.existsSync(coreDir)) {
    assertCoreIntelligencePresent(coreDir);
  }
  process.stdout.write(
    JSON.stringify(
      {
        ok: true,
        checked: {
          pureMarkdownSkills: [skillDir, extraSkillsDir].filter((d) => fs.existsSync(d)),
          standaloneOpenCodeKit: kitDir,
          privateCoreHarness: fs.existsSync(coreDir) ? coreDir : null
        }
      },
      null,
      2
    ) + '\n'
  );
}
