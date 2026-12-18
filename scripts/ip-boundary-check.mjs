import fs from 'node:fs';
import path from 'node:path';

/**
 * Proprietary Core Intelligence (Operational Cyber Ontology + Delta-Edge Knowledge Graph)
 * leakage signatures. External shareable thin skills (`packages/foss-remediator-skill/`,
 * `packages/skills/*`) MUST NEVER contain any of these proprietary identifiers, schemas,
 * algorithms, data filenames, or internal CLI/MCP subcommands.
 */
export const PROPRIETARY_CORE_LEAK_PATTERNS = [
  { id: 'PROP-MODULE', re: /\b(?:cyber-ontology|analysis-store|graph-advisor|ontology-bootstrap|core\/intelligence)\b/i },
  { id: 'PROP-DATA', re: /\b(?:ontology-core\.json|ontology-certified\.json|ontology-bootstrap-draft\.json|regulatory-packs\.json)\b/i },
  {
    id: 'PROP-ONTOLOGY-CMD',
    re: /\bontology[\s-]+(?:bootstrap|certify|check-drift|schema|validate)\b/i
  },
  {
    id: 'PROP-GRAPH-CMD',
    re: /\b(?:bom-leverage|blast-graph|toxic-combos|canary-plan|endpoint-exposure|simulate-upgrade|regulatory-posture|search-knowledge|agent-context|method-exposure|analysis-search|pass-history)\b/i
  },
  {
    id: 'PROP-SCHEMA-TABLE',
    re: /\b(?:graph_nodes|graph_edges_current|graph_edge_history|ontology_class_closure|entity_aliases|knowledge_fts|analysis_call_sites|analysis_remediation_passes|v_agent_architect_context|v_org_library_method_exposure)\b/i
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
