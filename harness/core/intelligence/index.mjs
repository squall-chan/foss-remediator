/**
 * PROPRIETARY CORE INTELLIGENCE ENGINE — INTERNAL ONLY (DO NOT DISTRIBUTE IN EXTERNAL SKILLS)
 *
 * Encapsulates the combined Operational Cyber Ontology + Delta-Edge Knowledge Graph +
 * Closed-Loop Remediation Intelligence + Scoped Confluence MCP Ontology Bootstrapper strictly
 * inside the private Cyber Core Harness (`@hkbank/cyber-core-harness`).
 *
 * Thin external Markdown skills (`packages/foss-remediator-skill/`, `packages/skills/*`) NEVER
 * bundle, inspect, or directly depend on this module — they interact only through the thin
 * task contract (`daily-run`, `portfolio-run`, `query app-breakdown|daily-diff|trend|repo-bundles`).
 */

export const PROPRIETARY_CORE_INTELLIGENCE = Object.freeze({
  module: '@hkbank/cyber-core-intelligence',
  classification: 'PROPRIETARY_CORE_ONLY',
  shareableInExternalSkills: false,
  components: [
    'cyber-ontology',
    'analysis-store',
    'graph-advisor',
    'ontology-bootstrap',
    'data/ontology-core.json',
    'data/regulatory-packs.json'
  ]
});

export * from './cyber-ontology.mjs';
export * from './analysis-store.mjs';
export * from './graph-advisor.mjs';
export * from './ontology-bootstrap.mjs';
