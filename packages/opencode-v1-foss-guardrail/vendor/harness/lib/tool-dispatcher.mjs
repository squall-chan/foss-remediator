import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

import { detectAdapter } from './adapter-loader.mjs';
import { groupByRepo, parseCiCsvFile } from './csv-intake.mjs';
import { acquireRepo, acquireRepoAsync } from './repo-manager.mjs';
import { mapWithConcurrency } from './resilience.mjs';
import { buildRepoMap, getCoverageMap, queryDependencySlice } from './repo-map.mjs';
import { buildCodeGraphSqlite, buildCodeGraphSqliteAsync, queryCodeGraphBySymbol, queryMethodParamContext } from './code-graph-sqlite.mjs';
import { classifyTrack, compareVersions, normalizeScaInput } from './sca-normalizer.mjs';
import {
  analyzeMajorUpgradeImpact,
  buildTrackEBlueprintPacket,
  generateNoFixProposal
} from './impact-analyzer.mjs';
import { buildReachabilityTriagePacket, verifySemanticExploitabilityDossier } from './semantic-reachability.mjs';
import { createOpenVexDocument, writeOpenVexFile } from './openvex.mjs';
import { captureGoldenMaster, diffGoldenMaster, triageGoldenMasterDiff, verifyGoldenMasterDiffTriage } from './golden-master.mjs';
import { buildPassFeedbackPacket, validateStrategyPivotDirective } from './dynamic-remediation-loop.mjs';
import { validateRecoveryHypothesis } from './build-failure-recovery.mjs';
import { evaluateCiBehavioralGate } from './ci-gate.mjs';
import { createCheckpoint, measureBlastRadius, rollbackCheckpoint } from './blast-radius.mjs';
import { writeEvidenceBundle, writeHumanReviewReport, writeSessionSummary } from './evidence-bundler.mjs';
import { computeArchitecturalImpact } from './architectural-narrative.mjs';
import { evaluateTestConfidence, generateTestPlan, runCallSiteMutationCheck, auditTestSuiteQuality } from './test-generator.mjs';
import { executeDeterministicCodemod } from './codemod-executor.mjs';
import { verifyAndDistillCodemod } from './codemod-distiller.mjs';
import { draftGroundedGovernanceBrief } from './governance-brief-drafter.mjs';
import { classifyAndPlanPrReviewThreads } from './pr-review-resolver.mjs';
import { runEnvPreflight } from './env-preflight.mjs';
import {
  aggregatePortfolioResults,
  aggregateSavedPortfolio,
  collectAppResultsFromWorkspaces,
  retryFailedPortfolioApps,
  runParallelPortfolio,
  runSingleRepoDeterministicPipeline,
  writeExecutivePortfolioSummary
} from './portfolio-orchestrator.mjs';
import { buildQuarantineRecoveryPlan, detectNexusQuarantine } from './nexus-quarantine.mjs';
import { lookupReliableCveFix } from './advisory-lookup.mjs';
import {
  discoverInternalRegistryUrls,
  finalizeExternalFixWithAllNexusDoubleCheck,
  queryExternalPublicRegistryFix,
  queryNexusAvailableVersions,
  reconcileFixWithNexus
} from './nexus-registry.mjs';
import { resolveEffectivePomChain } from './maven-bom-resolver.mjs';
import { evaluateSessionCompletion } from './policy-engine.mjs';
import { enhanceReachability, enhanceReachabilityAsync } from './native-reachability.mjs';
import {
  enrichCsvRowsWithSonatypeIq,
  enrichIqReportWithRemediationApi,
  extractCveDetailsFromIqReport,
  fetchSonatypeIqReport,
  summarizeSonatypeIqReport
} from './sonatype-iq.mjs';
import { createIqDiscoveryCoordinator } from './sonatype-iq-scanner.mjs';
import { loadSdlcContext } from './sdlc-context.mjs';
import { openCyberLedger, renderAppVulnerabilityBreakdownMarkdown, renderExecutiveKpiMarkdown } from './ledger-store.mjs';
import { applySotaSqlitePragmas } from './sqlite-optimizer.mjs';
import {
  buildDashboardGenerationPacket,
  extractRichSqliteDashboardContext,
  generateDashboardFromSqlite
} from './dashboard-generator.mjs';
import { reconcileSqliteSchema } from './sqlite-schema-reconciler.mjs';
import { discoverMarkdownSkills, listCyberTasks } from './cyber-core.mjs';
import {
  certifyOntologyDraft,
  checkOntologyDrift,
  runOntologyBootstrap
} from '../core/intelligence/ontology-bootstrap.mjs';
import {
  PHASES,
  TRACKS,
  getStateDir,
  initSession,
  loadState,
  recordBaselineQuarantine,
  recordBuildVerification,
  registerCve,
  saveState,
  sealBaselineFiles,
  setActiveCve,
  transitionPhase
} from './state-machine.mjs';

export const FOSS_TOOL_SCHEMAS = [
  {
    name: 'foss_state',
    description:
      'Manage per-CVE FOSS remediation workflow state, phase transitions, baseline sealing, and human-approval markers in .foss-remediator/state.json.',
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
    inputSchema: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['status', 'init', 'set-active', 'transition', 'seal-baseline', 'approve-plan', 'record-quarantine'] },
        targetDir: { type: 'string', description: 'Target repository directory (relative or absolute)' },
        cveId: { type: 'string' },
        phase: { type: 'string' },
        ecosystem: { type: 'string' },
        files: { type: 'array', items: { type: 'string' } },
        note: { type: 'string' },
        buildLog: { type: 'string', description: 'Build/install error output for Nexus quarantine detection' },
        compact: { type: 'boolean', description: 'Return compact Pointer-over-Payload summary to minimize LLM token footprint' }
      },
      required: ['action', 'targetDir']
    },
    outputSchema: {
      type: 'object',
      properties: {
        action: { type: 'string' },
        activeCve: { type: 'string' },
        phase: { type: 'string' },
        spilledToDisk: { type: 'boolean' }
      },
      additionalProperties: true
    }
  },
  {
    name: 'foss_repo_map',
    description:
      'Build or query the compact structural source map (.foss-remediator/repo-map.json) and per-repo SQLite Code Knowledge Graph (.foss-remediator/code-graph.sqlite) for method/parameter-level call-site context and symbol lookups.',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['build', 'slice', 'coverage-map', 'code-graph-build', 'method-param-context', 'query-symbol'] },
        targetDir: { type: 'string' },
        cveId: { type: 'string' },
        packageKey: { type: 'string' },
        query: { type: 'string' },
        importPrefixes: { type: 'array', items: { type: 'string' } },
        targetFiles: { type: 'array', items: { type: 'string' } },
        maxTokens: { type: 'number' }
      },
      required: ['action', 'targetDir']
    },
    outputSchema: {
      type: 'object',
      properties: {
        ecosystem: { type: 'string' },
        fileCount: { type: 'number' },
        callSiteCount: { type: 'number' },
        spilledToDisk: { type: 'boolean' }
      },
      additionalProperties: true
    }
  },
  {
    name: 'foss_sca',
    description:
      'Polyglot CI CSV/SCA/SBOM intake, Sonatype IQ report querying & enrichment, parallel divide-and-conquer portfolio remediation & executive summary aggregation, reachability triage, SemVer minor-first + >=3-month EOL track routing, and read-only Oracle 4 rescan.',
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
    inputSchema: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['batch-csv', 'portfolio-run', 'portfolio-retry', 'portfolio-aggregate', 'single-run', 'iq-query', 'advisory-lookup', 'nexus-check', 'triage-repo', 'rescan'] },
        csvPath: { type: 'string' },
        repoMapPath: { type: 'string' },
        iqReport: { type: 'string', description: 'Sonatype IQ report URL or local JSON path (for iq-query)' },
        iqReportMapPath: { type: 'string', description: 'Optional JSON map from Sonatype IQ report URL to local JSON fixture' },
        confluenceMapPath: { type: 'string' },
        advisoryMapPath: { type: 'string' },
        nexusMapPath: { type: 'string' },
        nexusUrl: { type: 'string' },
        nexusUrls: { type: 'string', description: 'Comma-separated internal Nexus / Artifactory URLs' },
        iqBaseUrl: { type: 'string', description: 'Internal Sonatype IQ Server base URL' },
        allowLiveAdvisory: { type: 'boolean' },
        enforceCooldown: { type: 'boolean', description: '72h release-age supply-chain cooldown (default true; bypassed automatically for CISA KEV)' },
        verifyBuild: { type: 'boolean', description: 'Run mandatory best-effort real native build & tests (default true)' },
        baseBranch: { type: 'string', description: 'Base Git branch (default main)' },
        reserveRatio: { type: 'number', description: 'CPU/RAM headroom reserve ratio (default 0.10 = 90% eager)' },
        emitTieredPrPackages: { type: 'boolean', description: 'Emit 3-tier PR-ready packages under /workspace/{repoSlug}' },
        workspaceOutputRoot: { type: 'string', description: 'Workspace output root for 3-tier PR packages' },
        runtimeTracePath: { type: 'string' },
        preferMinorOverVex: { type: 'boolean' },
        packageKey: { type: 'string' },
        installedVersion: { type: 'string' },
        ecosystem: { type: 'string' },
        outDir: { type: 'string' },
        workRoot: { type: 'string' },
        concurrency: {
          description: 'Optional concurrency override (omit or pass "auto" for maximally eager 90%-headroom auto parallelism)'
        },
        runId: { type: 'string' },
        applyQuickWins: { type: 'boolean' },
        skipAggregate: { type: 'boolean' },
        repoDirs: { type: 'array', items: { type: 'string' } },
        repoUrl: { type: 'string' },
        targetDir: { type: 'string' },
        scaReportPath: { type: 'string' },
        cveId: { type: 'string' },
        minEolMonths: { type: 'number' },
        skipMavenExec: { type: 'boolean' },
        compact: { type: 'boolean', description: 'Return compact Pointer-over-Payload summary for single-run (default true)' }
      },
      required: ['action']
    },
    outputSchema: {
      type: 'object',
      properties: {
        action: { type: 'string' },
        status: { type: 'string' },
        totalApps: { type: 'number' },
        spilledToDisk: { type: 'boolean' }
      },
      additionalProperties: true
    }
  },
  {
    name: 'foss_impact',
    description:
      'Deep-dive analyzer for Track D (Major upgrades: blast radius, code paths, FMEA, breaking APIs) and Track E (No upstream fix: 5-option remediation plan proposal).',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      properties: {
        targetDir: { type: 'string' },
        cveId: { type: 'string' },
        action: { type: 'string', enum: ['analyze', 'reachability-packet', 'verify-reachability-dossier', 'track-e-blueprint'] },
        skipMavenExec: { type: 'boolean' },
        apiDiffReport: { type: 'string' },
        failureDiagnostics: { type: 'string' },
        payloadJson: { type: 'string' }
      },
      required: ['targetDir', 'cveId']
    },
    outputSchema: {
      type: 'object',
      properties: {
        cveId: { type: 'string' },
        track: { type: 'string' },
        riskTier: { type: 'string' },
        spilledToDisk: { type: 'boolean' }
      },
      additionalProperties: true
    }
  },
  {
    name: 'foss_vex',
    description: 'Emit and schema-validate a machine-readable OpenVEX v0.2.0 statement for Track A unreachable CVEs (0 code edits).',
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      properties: {
        targetDir: { type: 'string' },
        cveId: { type: 'string' },
        productPurl: { type: 'string' },
        status: { type: 'string', enum: ['not_affected', 'fixed', 'affected', 'under_investigation'] },
        justification: { type: 'string' },
        impactStatement: { type: 'string' },
        evidenceRefs: { type: 'array', items: { type: 'string' } }
      },
      required: ['targetDir', 'cveId', 'productPurl', 'impactStatement']
    },
    outputSchema: {
      type: 'object',
      properties: {
        cveId: { type: 'string' },
        vexPath: { type: 'string' },
        valid: { type: 'boolean' }
      },
      additionalProperties: true
    }
  },
  {
    name: 'foss_golden_master',
    description: 'Capture deterministic Golden Master behavioral snapshots or diff baseline vs candidate snapshots.',
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['capture', 'diff', 'triage-diff', 'verify-diff-triage'] },
        targetDir: { type: 'string' },
        cveId: { type: 'string' },
        label: { type: 'string' },
        recordsJson: { type: 'string' },
        baselinePath: { type: 'string' },
        candidatePath: { type: 'string' },
        payloadJson: { type: 'string' }
      },
      required: ['action', 'targetDir']
    },
    outputSchema: {
      type: 'object',
      properties: {
        action: { type: 'string' },
        matched: { type: 'boolean' },
        snapshotPath: { type: 'string' }
      },
      additionalProperties: true
    }
  },
  {
    name: 'foss_audit',
    description:
      'Manage Phase 3 rollback checkpoints, measure blast radius against budgets, emit HKMA compliance evidence bundles, and generate HUMAN_REVIEW_REPORT.md.',
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
    inputSchema: {
      type: 'object',
      properties: {
        action: {
          type: 'string',
          enum: [
            'preflight',
            'sdlc-context',
            'check-completion',
            'checkpoint',
            'rollback',
            'blast-radius',
            'codemod',
            'verify-all',
            'ci-gate',
            'build-pass-feedback',
            'validate-and-apply-pivot',
            'apply-recovery-hypothesis',
            'bundle-evidence',
            'session-summary',
            'human-review-report',
            'ontology-bootstrap',
            'ontology-certify',
            'ontology-check-drift',
            'record-sdlc-link',
            'distill-codemod',
            'draft-governance-brief',
            'watchdog-inbox-push',
            'triage-pr-comments'
          ]
        },
        targetDir: { type: 'string' },
        cveId: { type: 'string' },
        agentMdPath: { type: 'string' },
        confluenceMapPath: { type: 'string' },
        fetchConfluence: { type: 'boolean' },
        checkpointPath: { type: 'string' },
        dataDir: { type: 'string' },
        dbPath: { type: 'string' },
        ontologyDir: { type: 'string' },
        payloadJson: { type: 'string' }
      },
      required: ['action', 'targetDir']
    },
    outputSchema: {
      type: 'object',
      properties: {
        action: { type: 'string' },
        passed: { type: 'boolean' },
        spilledToDisk: { type: 'boolean' }
      },
      additionalProperties: true
    }
  },
  {
    name: 'foss_test_gen',
    description:
      'Polyglot 6-dimension confidence test-case generator & scorer for Track D major upgrades and Track E EOL library removal/replacement.',
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['plan', 'scaffold', 'synthesis-context', 'confidence', 'audit-quality', 'verify-and-seal'] },
        targetDir: { type: 'string' },
        cveId: { type: 'string' },
        files: { type: 'array', items: { type: 'string' }, description: 'Test files to verify and SHA-256 seal (for verify-and-seal)' },
        writeToTestDir: { type: 'boolean' },
        threshold: { type: 'number' },
        apiDiffReport: { type: 'string' },
        strictMethodTraceability: { type: 'boolean' },
        enableMutationCheck: { type: 'boolean' },
        requireStructuredComments: { type: 'boolean', description: 'Enforce structured developer rationale comments (CVE, Call-Site, Return-Contract, Failure-Mode, Principles, Rationale)' },
        runBaselineTests: { type: 'boolean' },
        coveragePath: { type: 'string' },
        compact: { type: 'boolean', description: 'Return compact synthesis-context omitting verbose testing catalog prose' }
      },
      required: ['action', 'targetDir', 'cveId']
    },
    outputSchema: {
      type: 'object',
      properties: {
        cveId: { type: 'string' },
        confidenceScore: { type: 'number' },
        passed: { type: 'boolean' },
        spilledToDisk: { type: 'boolean' }
      },
      additionalProperties: true
    }
  },
  {
    name: 'foss_agent_context',
    description:
      'Lean read-only semantic context tool for subagents (4 actions: agent-context, pass-history, analysis-search, method-exposure) — cuts ~540 schema tokens/turn vs full foss_query.',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['agent-context', 'pass-history', 'analysis-search', 'method-exposure'] },
        dataDir: { type: 'string' },
        dbPath: { type: 'string' },
        role: { type: 'string', description: 'architect | test-architect | remediator | reviewer' },
        applicationId: { type: 'string' },
        cveId: { type: 'string' },
        packageKey: { type: 'string' },
        libraryMethod: { type: 'string' },
        analysisId: { type: 'string' },
        query: { type: 'string' },
        entityType: { type: 'string' },
        limit: { type: 'number' }
      },
      required: ['action']
    },
    outputSchema: {
      type: 'object',
      properties: {
        role: { type: 'string' },
        spilledToDisk: { type: 'boolean' }
      },
      additionalProperties: true
    }
  },
  {
    name: 'foss_query',
    description:
      'Read-only structured query tool for external apps and agents: query latest daily vulnerabilities grouped by application_id, Day T vs Day T-1 diffs, multi-day burn-down trends, cross-org CVE blast searches, and equipped cyber tasks/skills from the SQLite WAL ledger.',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      properties: {
        action: {
          type: 'string',
          enum: [
            'app-breakdown',
            'executive-kpis',
            'latest-by-app',
            'daily-diff',
            'trend',
            'search-cve',
            'list-tasks',
            'list-skills',
            'ontology-schema',
            'ontology-validate',
            'bom-leverage',
            'blast-graph',
            'toxic-combos',
            'regulatory-posture',
            'search-knowledge',
            'canary-plan',
            'endpoint-exposure',
            'simulate-upgrade',
            'repo-bundles',
            'dlq-list',
            'dlq-stats',
            'dlq-clusters',
            'workflow-status',
            'agent-context',
            'method-exposure',
            'analysis-search',
            'pass-history',
            'value-streams',
            'schema-reconcile-packet',
            'apply-schema-reconciliation',
            'dashboard-context',
            'dashboard-generate',
            'memory-stats',
            'strategy-leaderboard',
            'db-health'
          ]
        },
        dataDir: { type: 'string', description: 'Path to mounted persistent Cyber Ledger data directory (or CYBER_DATA_DIR / FOSS_DATA_DIR)' },
        dbPath: { type: 'string', description: 'Explicit path to SQLite ledger file on mounted external folder (or CYBER_LEDGER_DB_PATH / FOSS_LEDGER_DB_PATH)' },
        ontologyDir: { type: 'string', description: 'Optional override for co-located persisted ontology directory (defaults to <dirname(dbPath)>/ontology)' },
        taskType: { type: 'string', description: 'Cyber task namespace (default: foss-remediation)' },
        role: { type: 'string', description: 'Agent semantic view role (architect | test-architect | remediator | reviewer)' },
        libraryMethod: { type: 'string' },
        analysisId: { type: 'string' },
        entityType: { type: 'string' },
        applicationId: { type: 'string' },
        repoSlug: { type: 'string' },
        gitRepoUrl: { type: 'string' },
        orgUnit: { type: 'string' },
        cveId: { type: 'string' },
        findingId: { type: 'string' },
        packageKey: { type: 'string' },
        targetVersion: { type: 'string' },
        track: { type: 'string' },
        jurisdiction: { type: 'string', description: 'Regulatory pack (default HK-HKMA; supports GLOBAL-CORE, PCI-DSS-4, EU-DORA, UK-PRA-FCA, US-FFIEC-NYDFS-SOX, SG-MAS-TRM, AU-APRA-CPS234, CH-FINMA, ALL)' },
        query: { type: 'string', description: 'BM25 FTS5 query string for search-knowledge' },
        docType: { type: 'string' },
        ecosystem: { type: 'string' },
        maxDepth: { type: 'number' },
        limit: { type: 'number' },
        snapshotDate: { type: 'string' },
        compareDate: { type: 'string' },
        diffType: { type: 'string' },
        minSeverity: { type: 'string' },
        onlyOpen: { type: 'boolean' },
        includeFindings: { type: 'boolean', description: 'Include per-CVE rows in app-breakdown (default true)' },
        format: { type: 'string', enum: ['json', 'markdown'], description: 'Optional output format for app-breakdown / executive-kpis (default json)' },
        compact: { type: 'boolean', description: 'Return compact Markdown-only response when format=markdown' },
        developersCount: { type: 'number', description: 'Number of developers for 3-7 day fix forecast (executive-kpis)' },
        effectiveHoursPerDay: { type: 'number', description: 'Effective coding/review hours per developer per day (default 5.0)' },
        days: { type: 'number' },
        status: { type: 'string' },
        failurePattern: { type: 'string' },
        workflowId: { type: 'string' },
        planJson: { type: 'string', description: 'JSON schema reconciliation plan for apply-schema-reconciliation' },
        preset: { type: 'string', description: 'Dashboard preset: executive | ciso-risk | engineering-delivery | ai-roi-ops' },
        theme: { type: 'string', description: 'Dashboard theme: editorial-ivory | obsidian-slate | cobalt-brief' },
        title: { type: 'string' },
        userPrompt: { type: 'string', description: 'User goal for dashboard-context LLM authoring packet' },
        outputMode: { type: 'string', enum: ['spec', 'custom-html'], description: 'Target LLM output format for dashboard-context' },
        specJson: { type: 'string', description: 'Custom declarative DashboardSpec JSON for dashboard-generate' },
        customHtml: { type: 'string', description: 'Bespoke LLM-authored HTML to validate and hydrate with live SQLite context' },
        outPath: { type: 'string', description: 'Output HTML file path for dashboard-generate' },
        valueStreamMapPath: { type: 'string', description: 'Optional CSV/JSON value stream overlay file' },
        ragPolicyPath: { type: 'string', description: 'Optional senior-aligned RAG policy JSON (RAG is omitted when unset)' },
        skillDirs: { type: 'array', items: { type: 'string' } }
      },
      required: ['action']
    },
    outputSchema: {
      type: 'object',
      properties: {
        snapshotDate: { type: 'string' },
        totalApps: { type: 'number' },
        spilledToDisk: { type: 'boolean' }
      },
      additionalProperties: true
    }
  }
];

/**
 * MCP 2025-2026 Deferred Tool Search Schema (exposed ONLY when `FOSS_MCP_DEFERRED_TOOLS=1`).
 * Allows an agent to start with <=3 lightweight entry tools (~80% lower upfront schema context)
 * and dynamically load full schemas for specialized tools on demand.
 */
export const FOSS_TOOL_SEARCH_SCHEMA = Object.freeze({
  name: 'foss_tool_search',
  description:
    'Search and dynamically load full JSON schemas for deferred FOSS Remediator MCP tools (e.g., "vex", "golden_master", "test_gen", "audit", "impact", "query", "repo_map").',
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  inputSchema: {
    type: 'object',
    properties: {
      query: { type: 'string', description: 'Keyword or tool/action name to search for' },
      limit: { type: 'number', description: 'Max matching tool schemas to return (default 5)' }
    },
    required: ['query']
  },
  outputSchema: {
    type: 'object',
    properties: {
      query: { type: 'string' },
      matchedCount: { type: 'number' },
      totalAvailable: { type: 'number' },
      tools: { type: 'array', items: { type: 'object' } }
    },
    additionalProperties: true
  }
});

export const DEFERRED_BOOTSTRAP_TOOL_NAMES = Object.freeze(['foss_sca', 'foss_agent_context']);

/**
 * Returns the compact bootstrap tool list for `FOSS_MCP_DEFERRED_TOOLS=1` (at most 3 tools:
 * `foss_sca`, `foss_agent_context` [when permitted for role], plus `foss_tool_search`).
 */
export function getDeferredMcpTools(role = 'all', { exposure = 'core' } = {}) {
  const permitted = filterToolsForRole(FOSS_TOOL_SCHEMAS, role, { exposure });
  const bootstrap = permitted.filter((t) => DEFERRED_BOOTSTRAP_TOOL_NAMES.includes(t.name));
  const selected = bootstrap.length > 0 ? bootstrap : permitted.slice(0, 2);
  return [...selected, FOSS_TOOL_SEARCH_SCHEMA];
}

/**
 * Searches permitted deferred tool schemas by tool name, description, or action enum tokens.
 */
export function searchDeferredFossTools(query = '', { role = 'all', exposure = 'core', limit = 5 } = {}) {
  const permitted = filterToolsForRole(FOSS_TOOL_SCHEMAS, role, { exposure });
  const tokens = String(query || '')
    .toLowerCase()
    .split(/[^a-z0-9_-]+/)
    .filter(Boolean);
  const scored = permitted
    .map((tool) => {
      const actions = tool.inputSchema?.properties?.action?.enum || [];
      const haystack = `${tool.name} ${tool.description || ''} ${actions.join(' ')}`.toLowerCase();
      let score = 0;
      if (tokens.length === 0) {
        score = 1;
      } else {
        for (const tok of tokens) {
          if (tool.name.toLowerCase().includes(tok)) score += 10;
          if (actions.some((a) => String(a).toLowerCase().includes(tok))) score += 6;
          if (haystack.includes(tok)) score += 2;
        }
      }
      return { tool, score };
    })
    .filter((x) => x.score > 0)
    .sort((a, b) => b.score - a.score)
    .slice(0, Math.max(1, Number(limit || 5)));

  return {
    query: String(query || ''),
    matchedCount: scored.length,
    totalAvailable: permitted.length,
    tools: scored.map((s) => s.tool)
  };
}

/**
 * Builds an MCP 2025-06-18 `elicitation/create` Form Mode JSON-RPC 2.0 request for Track E
 * `GR-008` Human-in-the-Loop architectural approval (replaces ad-hoc prose pauses with typed forms).
 */
export function buildTrackEElicitationRequest({
  cveId,
  packageKey,
  options = [
    'Option 1: Replace with Nexus-Approved Alternative Library',
    'Option 2: Interim Virtual-Patch Compensating Control (WAF/Filter/JEP-290)',
    'Option 3: Targeted Vendor Patch / Internal Fork',
    'Option 4: Remove Unused Feature / Isolate Component',
    'Option 5: Time-Bound AppSec Risk Acceptance Waiver'
  ],
  proposalPath = null,
  virtualPatches = [],
  requestId = `elicit-${Date.now()}`
} = {}) {
  const safeOptions = Array.isArray(options) && options.length > 0
    ? options.map((o) => (typeof o === 'string' ? o : o.title || o.label || String(o)))
    : ['Option 1: Replace Library', 'Option 2: Virtual Patch'];
  return {
    jsonrpc: '2.0',
    id: requestId,
    method: 'elicitation/create',
    params: {
      mode: 'form',
      message: `GR-008 Track E Human-in-the-Loop Approval required for ${cveId || 'UNKNOWN_CVE'} (${packageKey || 'unknown-package'}).${proposalPath ? ` Proposal: ${proposalPath}.` : ''}${virtualPatches.length > 0 ? ` ${virtualPatches.length} interim virtual-patch shim(s) ready.` : ''}`,
      requestedSchema: {
        type: 'object',
        properties: {
          selectedOption: {
            type: 'string',
            title: 'Approved Remediation Option',
            enum: safeOptions
          },
          applyVirtualPatchInterim: {
            type: 'boolean',
            title: 'Apply interim virtual-patch compensating control immediately?',
            default: virtualPatches.length > 0
          },
          approvalTicket: {
            type: 'string',
            title: 'Change / AppSec Approval Ticket (e.g. CHG0012345 or JIRA-SEC-42)'
          },
          rationale: {
            type: 'string',
            title: 'Approver Rationale / Constraints'
          }
        },
        required: ['selectedOption']
      }
    }
  };
}

/**
 * Validates and normalizes an MCP `elicitation/create` client response into a structured GR-008 approval decision.
 */
export function parseTrackEElicitationResponse(response) {
  const result = response?.result || response || {};
  const action = String(result.action || 'cancel').toLowerCase();
  const content = result.content && typeof result.content === 'object' ? result.content : {};
  const approved = action === 'accept' && Boolean(content.selectedOption);
  return {
    approved,
    action,
    selectedOption: approved ? String(content.selectedOption) : null,
    applyVirtualPatchInterim: Boolean(content.applyVirtualPatchInterim),
    approvalTicket: content.approvalTicket ? String(content.approvalTicket) : null,
    rationale: content.rationale ? String(content.rationale) : null
  };
}

export const PROPRIETARY_CORE_ONLY_ACTIONS = Object.freeze({
  foss_audit: new Set(['ontology-bootstrap', 'ontology-certify', 'ontology-check-drift', 'record-sdlc-link']),
  foss_agent_context: new Set(['agent-context', 'method-exposure', 'analysis-search', 'pass-history']),
  foss_query: new Set([
    'ontology-schema',
    'ontology-validate',
    'bom-leverage',
    'blast-graph',
    'toxic-combos',
    'regulatory-posture',
    'search-knowledge',
    'canary-plan',
    'endpoint-exposure',
    'simulate-upgrade',
    'agent-context',
    'method-exposure',
    'analysis-search',
    'pass-history',
    'schema-reconcile-packet',
    'apply-schema-reconciliation',
    'memory-stats',
    'strategy-leaderboard',
    'db-health'
  ])
});

export function isProprietaryCoreAction(toolName, action) {
  const blocked = PROPRIETARY_CORE_ONLY_ACTIONS[toolName];
  return Boolean(blocked && action && blocked.has(String(action)));
}

const ROLE_TOOL_ALLOWLIST = {
  architect: new Set(['foss_repo_map', 'foss_impact', 'foss_sca', 'foss_agent_context', 'foss_query', 'foss_state']),
  'remediation-architect': new Set(['foss_repo_map', 'foss_impact', 'foss_sca', 'foss_agent_context', 'foss_query', 'foss_state']),
  triage: new Set(['foss_sca', 'foss_repo_map', 'foss_state', 'foss_vex', 'foss_impact']),
  remediator: new Set(['foss_state', 'foss_repo_map', 'foss_impact', 'foss_audit']),
  'test-architect': new Set(['foss_repo_map', 'foss_impact', 'foss_test_gen', 'foss_golden_master', 'foss_state', 'foss_agent_context']),
  verifier: new Set(['foss_state', 'foss_sca', 'foss_golden_master', 'foss_audit']),
  reviewer: new Set(['foss_audit', 'foss_repo_map', 'foss_state', 'foss_agent_context']),
  reader: new Set(['foss_query']),
  'thin-reader': new Set(['foss_query'])
};

// Action-level role scoping (Wave 3 B-OPT): strips mutating actions from read-only subagent roles
// and removes ~500-900 unneeded enum tokens per turn while enforcing runtime permission checks!
const ROLE_ACTION_ALLOWLIST = {
  architect: {
    foss_state: new Set(['status']),
    foss_sca: new Set(['advisory-lookup', 'nexus-check', 'iq-query', 'rescan']),
    foss_impact: new Set(['analyze', 'reachability-packet', 'verify-reachability-dossier', 'track-e-blueprint']),
    foss_query: new Set(['agent-context', 'method-exposure', 'analysis-search', 'pass-history', 'bom-leverage', 'blast-graph', 'simulate-upgrade', 'search-knowledge', 'memory-stats', 'strategy-leaderboard'])
  },
  'remediation-architect': {
    foss_state: new Set(['status']),
    foss_sca: new Set(['advisory-lookup', 'nexus-check', 'iq-query', 'rescan']),
    foss_impact: new Set(['analyze', 'reachability-packet', 'verify-reachability-dossier', 'track-e-blueprint']),
    foss_query: new Set(['agent-context', 'method-exposure', 'analysis-search', 'pass-history', 'bom-leverage', 'blast-graph', 'simulate-upgrade', 'search-knowledge', 'memory-stats', 'strategy-leaderboard'])
  },
  reviewer: {
    foss_state: new Set(['status']),
    foss_audit: new Set(['blast-radius', 'check-completion', 'ci-gate', 'sdlc-context'])
  },
  'test-architect': {
    foss_state: new Set(['status', 'seal-baseline', 'transition'])
  }
};

export function isActionPermittedForRole(role = 'all', toolName, action) {
  const normalized = String(role || 'all').trim().toLowerCase();
  const toolAllow = ROLE_TOOL_ALLOWLIST[normalized];
  if (toolAllow && !toolAllow.has(toolName)) return false;
  const actionMap = ROLE_ACTION_ALLOWLIST[normalized];
  const allowedActions = actionMap?.[toolName];
  if (allowedActions && action && !allowedActions.has(String(action))) return false;
  return true;
}

function scopeSchemaActionsForRole(toolSchema, role) {
  const allowedActions = ROLE_ACTION_ALLOWLIST[role]?.[toolSchema.name];
  if (!allowedActions) return toolSchema;
  const props = { ...(toolSchema.inputSchema?.properties || {}) };
  if (props.action?.enum) {
    props.action = {
      ...props.action,
      enum: props.action.enum.filter((a) => allowedActions.has(a))
    };
  }
  return {
    ...toolSchema,
    inputSchema: {
      ...toolSchema.inputSchema,
      properties: props
    }
  };
}

function stripProprietaryActionsFromSchema(toolSchema) {
  const blocked = PROPRIETARY_CORE_ONLY_ACTIONS[toolSchema.name];
  if (!blocked) return toolSchema;
  const props = { ...(toolSchema.inputSchema?.properties || {}) };
  if (props.action?.enum) {
    props.action = {
      ...props.action,
      enum: props.action.enum.filter((a) => !blocked.has(a))
    };
  }
  delete props.ontologyDir;
  return {
    ...toolSchema,
    inputSchema: {
      ...toolSchema.inputSchema,
      properties: props
    }
  };
}

/**
 * Role-scoped tool & action schema filter (saves ~1,500-2,400 input tokens per subagent turn
 * by exposing only the exact tools & actions relevant to that agent's role) AND enforces the
 * proprietary Core vs. Thin-Skill exposure boundary when `exposure === 'thin-skill'`.
 */
export function filterToolsForRole(
  schemas = FOSS_TOOL_SCHEMAS,
  role = 'all',
  { exposure = process.env.CYBER_CORE_EXPOSURE || 'core' } = {}
) {
  const normalized = String(role || 'all').trim().toLowerCase();
  const isThinExposure =
    String(exposure || 'core').trim().toLowerCase() === 'thin-skill' ||
    normalized === 'thin-skill' ||
    normalized === 'thin-reader';
  const allow = ROLE_TOOL_ALLOWLIST[normalized];
  let filtered = allow ? schemas.filter((s) => allow.has(s.name)) : schemas;
  if (isThinExposure) {
    filtered = filtered
      .filter((s) => s.name !== 'foss_agent_context')
      .map(stripProprietaryActionsFromSchema);
  }
  if (ROLE_ACTION_ALLOWLIST[normalized]) {
    filtered = filtered.map((s) => scopeSchemaActionsForRole(s, normalized));
  }
  return filtered;
}

/**
 * Pointer-over-Payload state projection: returns a compact summary + on-disk state file pointer
 * instead of dumping verbose SHA-256 maps and full historical logs into the LLM context window.
 */
export function toCompactStatePointer(dir, state) {
  if (!state) return { active: false, targetDir: dir };
  const cves = {};
  for (const [id, entry] of Object.entries(state.cves || {})) {
    cves[id] = {
      phase: entry.phase,
      track: entry.track,
      pkg: entry.packageKey,
      from: entry.installedVersion,
      to: entry.targetVersion || null,
      impactAssessed: Boolean(entry.impactAssessed),
      quarantined: Boolean(entry.quarantineInfo?.quarantined)
    };
  }
  const sealedCount = Math.max(
    Object.keys(state.sealedBaselineHashes || state.sealedFiles || {}).length,
    Array.isArray(state.sealedBaselineFiles) ? state.sealedBaselineFiles.length : 0
  );
  return {
    active: true,
    ecosystem: state.ecosystem,
    branch: state.branch,
    activeCve: state.activeCveId || state.activeCve || null,
    activeCveId: state.activeCveId || state.activeCve || null,
    sealedFilesCount: sealedCount,
    cveCount: Object.keys(cves).length,
    cves,
    statePath: path.join(getStateDir(dir), 'state.json')
  };
}

export async function executeFossTool(name, input = {}, workspaceDir = process.cwd()) {
  const resolveDir = (d) => path.resolve(workspaceDir, d || '.');

  if (name === 'foss_state') {
    const dir = resolveDir(input.targetDir);
    if (input.action === 'status') {
      const state = loadState(dir);
      if (!state) return { active: false, targetDir: dir };
      return input.compact ? toCompactStatePointer(dir, state) : state;
    }
    if (input.action === 'init') return initSession(dir, { ecosystem: input.ecosystem || 'unknown' });
    if (input.action === 'set-active') {
      if (!input.cveId) throw new Error('cveId is required for set-active');
      return setActiveCve(dir, input.cveId);
    }
    if (input.action === 'transition') {
      if (!input.cveId || !input.phase) throw new Error('cveId and phase are required for transition');
      return transitionPhase(dir, input.cveId, input.phase, { note: input.note });
    }
    if (input.action === 'seal-baseline') {
      if (!input.files?.length) throw new Error('files array is required for seal-baseline');
      const state = loadState(dir);
      const activeCveId = input.cveId || state?.activeCve || state?.activeCveId || null;
      let plan = null;
      if (activeCveId) {
        const planPath = path.join(getStateDir(dir), 'evidence', activeCveId, 'test-plan.json');
        if (fs.existsSync(planPath)) {
          try {
            plan = JSON.parse(fs.readFileSync(planPath, 'utf8'));
          } catch {
            plan = null;
          }
        }
        if (!plan && state?.cves?.[activeCveId]) {
          plan = {
            cveId: activeCveId,
            packageKey: state.cves[activeCveId].packageKey,
            importPrefixes: state.cves[activeCveId].importPrefixes || []
          };
        }
      }
      const strictTrace = Boolean(plan?.methodParamContext?.callSiteGraph?.length > 0);
      const quality = auditTestSuiteQuality({
        repoDir: dir,
        plan,
        testFiles: input.files,
        strictMethodTraceability: strictTrace,
        forbidStaticTemplates: true
      });
      if (!quality.passed) {
        throw new Error(`GR-010 BLOCKED seal-baseline: ${quality.summary}`);
      }
      return { ...sealBaselineFiles(dir, activeCveId, input.files), qualityAudit: quality };
    }
    if (input.action === 'approve-plan') {
      if (!input.cveId) throw new Error('cveId is required for approve-plan');
      const approver = String(input.approver || input.note || '').trim();
      if (!approver) {
        throw new Error('GR-008 BLOCKED approve-plan: explicit human approver identity/ticket reference (approver or note) is required.');
      }
      const state = loadState(dir);
      if (!state?.cves?.[input.cveId]) throw new Error(`Unknown CVE ${input.cveId}`);
      state.cves[input.cveId].humanApprovedPlan = true;
      state.cves[input.cveId].humanApprovedBy = approver;
      state.cves[input.cveId].humanApprovedAt = new Date().toISOString();
      saveState(dir, state);
      return state.cves[input.cveId];
    }
    if (input.action === 'record-quarantine') {
      if (!input.cveId) throw new Error('cveId is required for record-quarantine');
      const cveId = String(input.cveId).toUpperCase();
      const detected = detectNexusQuarantine({ output: input.buildLog || input.note || '' });
      const state = recordBaselineQuarantine(dir, cveId, {
        vendor: detected.vendor || 'sonatype-nexus-firewall',
        quarantinedArtifacts: detected.quarantinedArtifacts,
        detail: detected.rawExcerpt || input.note || '',
        sealedFiles: input.files || []
      });
      const cve = state.cves[cveId];
      return {
        recorded: true,
        cveId,
        phase: cve.phase,
        detected,
        recoveryPlan: buildQuarantineRecoveryPlan({
          track: cve.track,
          cveId,
          packageKey: cve.packageKey,
          installedVersion: cve.installedVersion,
          targetVersion: cve.targetVersion,
          quarantineInfo: detected
        })
      };
    }
    throw new Error(`Unsupported action: ${input.action}`);
  }

  if (name === 'foss_repo_map') {
    const dir = resolveDir(input.targetDir);
    const det = await detectAdapter(dir);
    // Code-graph actions read/write `.foss-remediator/code-graph.sqlite` directly — skip unused buildRepoMap()!
    if (input.action === 'code-graph-build') {
      return buildCodeGraphSqliteAsync(dir, { ecosystem: det.ecosystem, profile: det.profile });
    }
    if (input.action === 'method-param-context') {
      let importPrefixes = input.importPrefixes || [];
      let symbolPatterns = [];
      let packageKey = input.packageKey || null;
      if (input.cveId) {
        const enriched = normalizeScaInput([{ cveId: input.cveId, packageKey }], { format: 'csv' })[0];
        if (!importPrefixes.length) importPrefixes = enriched.importPrefixes || [];
        symbolPatterns = enriched.vulnerableSymbols || [];
        if (!packageKey) packageKey = enriched.packageKey || null;
      }
      return queryMethodParamContext(dir, {
        packageKey,
        importPrefixes,
        symbolPatterns,
        cveId: input.cveId || null,
        ecosystem: det.ecosystem,
        maxTokens: Number(input.maxTokens || 2800)
      });
    }
    if (input.action === 'query-symbol') {
      return queryCodeGraphBySymbol(dir, {
        query: input.query || '',
        limit: Number(input.limit || 10),
        ecosystem: det.ecosystem
      });
    }

    const repoMap = buildRepoMap(dir, { ecosystem: det.ecosystem, profile: det.profile });
    if (input.action === 'build') {
      return {
        ecosystem: det.ecosystem,
        summary: repoMap.summary,
        topCentralFiles: [...repoMap.files]
          .sort((a, b) => b.centralityScore - a.centralityScore)
          .slice(0, 10)
          .map((f) => ({ path: f.path, role: f.role, centralityScore: f.centralityScore, endpoints: f.httpEndpoints }))
      };
    }
    if (input.action === 'slice') {
      let importPrefixes = input.importPrefixes || [];
      let symbolPatterns = [];
      if (input.cveId) {
        const enriched = normalizeScaInput([{ cveId: input.cveId }], { format: 'csv' })[0];
        if (!importPrefixes.length) importPrefixes = enriched.importPrefixes;
        symbolPatterns = enriched.vulnerableSymbols;
      }
      return queryDependencySlice(repoMap, {
        repoDir: dir,
        importPrefixes,
        symbolPatterns,
        maxTokens: input.maxTokens || 1500
      });
    }
    if (input.action === 'coverage-map') {
      return getCoverageMap(repoMap, input.targetFiles || []);
    }
    throw new Error(`Unsupported action: ${input.action}`);
  }

  if (name === 'foss_sca') {
    if (input.action === 'batch-csv') {
      if (!input.csvPath) throw new Error('csvPath is required for batch-csv');
      const { rows, warnings } = parseCiCsvFile(path.resolve(workspaceDir, input.csvPath));
      const grouped = groupByRepo(rows);
      const repoMap = input.repoMapPath
        ? JSON.parse(fs.readFileSync(path.resolve(workspaceDir, input.repoMapPath), 'utf8'))
        : {};
      const workRoot = path.resolve(workspaceDir, '.foss-remediator/workspaces');
      const runId = new Date().toISOString().slice(0, 10);
      const batchConcurrency =
        input.concurrency && input.concurrency !== 'auto' ? Math.max(1, Number(input.concurrency) || 12) : 12;
      const repos = await mapWithConcurrency(Array.from(grouped.entries()), batchConcurrency, async ([repoUrl, repoRows]) => {
        const baseBranch = repoRows.find((r) => r.branch)?.branch || input.baseBranch || 'main';
        const acq = await acquireRepoAsync(repoUrl, { workRoot, repoMap, runId, baseBranch });
        if (!loadState(acq.repoDir)) initSession(acq.repoDir, { ecosystem: 'pending', repoUrl, branch: acq.branch });
        return { ...acq, cves: repoRows.map((r) => r.cveId) };
      });
      return { runId, totalRows: rows.length, warnings, repositories: repos };
    }

    if (input.action === 'iq-query') {
      if (!input.iqReport && !input.targetDir) throw new Error('iqReport (or targetDir for CLM fallback) is required for iq-query');
      const iqReportMap = input.iqReportMapPath
        ? JSON.parse(fs.readFileSync(path.resolve(workspaceDir, input.iqReportMapPath), 'utf8'))
        : {};
      const iqBaseUrl = input.iqBaseUrl || process.env.SONATYPE_IQ_URL || null;
      let fetched = input.iqReport
        ? await fetchSonatypeIqReport(input.iqReport, { iqReportMap, iqBaseUrl, baseDir: workspaceDir })
        : { loaded: false, warning: 'No iqReport URL supplied; attempting live CLM build fallback.' };
      if (!fetched.loaded && input.targetDir) {
        const targetRepo = resolveDir(input.targetDir);
        const det = await detectAdapter(targetRepo);
        const appId = input.applicationId || path.basename(targetRepo);
        const coord = createIqDiscoveryCoordinator({ restDiscoveryFirst: false });
        const liveScan = await coord.discoverForApplication({
          repoDir: targetRepo,
          repoUrl: targetRepo,
          ecosystem: det.ecosystem,
          applicationId: appId,
          appName: appId,
          iqServerUrl: iqBaseUrl,
          preferRestDiscovery: false
        });
        if (liveScan?.iqRawData) {
          fetched = {
            loaded: true,
            source: `clm-build-fallback(${liveScan.discoverySource})`,
            data: liveScan.iqRawData,
            reportUrl: liveScan.reportUrl || input.iqReport || null
          };
        }
      }
      if (!fetched.loaded) return { loaded: false, reportUrl: input.iqReport || null, warning: fetched.warning };
      if (fetched.source === 'http-api' && !input.offline) {
        await enrichIqReportWithRemediationApi(fetched, {
          targetCves: input.cveId ? [input.cveId] : null,
          offline: Boolean(input.offline)
        });
      }
      const effectiveUrl = fetched.reportUrl || input.iqReport || null;
      if (input.cveId) {
        return {
          loaded: true,
          source: fetched.source,
          ...extractCveDetailsFromIqReport(fetched.data, { cveId: input.cveId, packageKey: input.packageKey || null, reportUrl: effectiveUrl })
        };
      }
      return {
        loaded: true,
        source: fetched.source,
        ...summarizeSonatypeIqReport(fetched.data, { reportUrl: effectiveUrl })
      };
    }

    if (input.action === 'advisory-lookup') {
      if (!input.cveId) throw new Error('cveId is required for advisory-lookup');
      const advisoryMap = input.advisoryMapPath
        ? JSON.parse(fs.readFileSync(path.resolve(workspaceDir, input.advisoryMapPath), 'utf8'))
        : {};
      return lookupReliableCveFix(input.cveId, {
        packageKey: input.packageKey || null,
        ecosystem: input.ecosystem || null,
        advisoryMap,
        allowNetwork: Boolean(input.allowLiveAdvisory)
      });
    }

    if (input.action === 'nexus-check') {
      if (!input.cveId || !input.packageKey) throw new Error('cveId and packageKey are required for nexus-check');
      const advisoryMap = input.advisoryMapPath
        ? JSON.parse(fs.readFileSync(path.resolve(workspaceDir, input.advisoryMapPath), 'utf8'))
        : {};
      const nexusVersionMap = input.nexusMapPath
        ? JSON.parse(fs.readFileSync(path.resolve(workspaceDir, input.nexusMapPath), 'utf8'))
        : {};
      const resolvedInternalNexusUrls = discoverInternalRegistryUrls({
        repoDir: input.targetDir ? path.resolve(workspaceDir, input.targetDir) : workspaceDir,
        nexusUrl: input.nexusUrl || null,
        nexusUrls: input.nexusUrls || process.env.NEXUS_URLS || null
      });
      const [advisory, nexusInfo] = await Promise.all([
        lookupReliableCveFix(input.cveId, {
          packageKey: input.packageKey,
          ecosystem: input.ecosystem || null,
          installedVersion: input.installedVersion || null,
          advisoryMap,
          allowNetwork: Boolean(input.allowLiveAdvisory)
        }),
        queryNexusAvailableVersions({
          ecosystem: input.ecosystem || null,
          packageKey: input.packageKey,
          nexusUrl: null,
          nexusUrls: resolvedInternalNexusUrls.length > 0 ? resolvedInternalNexusUrls : null,
          nexusVersionMap
        })
      ]);
      let reconciliation = reconcileFixWithNexus({
        ecosystem: input.ecosystem || null,
        packageKey: input.packageKey,
        installedVersion: input.installedVersion || '0.0.0',
        reliableFixedVersions: advisory.fixedVersions,
        advisoryReferences: advisory.references || [],
        nexusInfo,
        enforceCooldown: input.enforceCooldown !== false,
        isKev: Boolean(advisory.kev),
        minEolMonths: Number(input.minEolMonths ?? 3)
      });
      if (
        !reconciliation.selectedVersion &&
        (reconciliation.status === 'RELIABLE_FIX_MISSING_IN_NEXUS' || reconciliation.status === 'NO_FIX_AVAILABLE')
      ) {
        reconciliation = await finalizeExternalFixWithAllNexusDoubleCheck({
          reconciliation,
          ecosystem: input.ecosystem || null,
          packageKey: input.packageKey,
          installedVersion: input.installedVersion || '0.0.0',
          advisoryReferences: advisory.references || [],
          nexusInfo,
          nexusUrls: resolvedInternalNexusUrls,
          allowExternalNetwork: Boolean(input.allowLiveAdvisory),
          offline: Boolean(input.offline),
          minEolMonths: Number(input.minEolMonths ?? 3)
        });
      }
      return {
        advisory,
        nexusInfo,
        reconciliation,
        internalNexusExhaustion: reconciliation.internalNexusExhaustion || null,
        externalFixVersion: !reconciliation.selectedVersion ? reconciliation.externalFixVersion || null : null,
        externalFixUrl: !reconciliation.selectedVersion ? reconciliation.externalFixUrl || null : null,
        externalLatestMinorVersion: !reconciliation.selectedVersion ? reconciliation.externalLatestMinorVersion || null : null,
        externalLatestMajorVersion: !reconciliation.selectedVersion ? reconciliation.externalLatestMajorVersion || null : null,
        externalMinorPackageUrl: !reconciliation.selectedVersion ? reconciliation.externalMinorPackageUrl || null : null,
        externalMajorPackageUrl: !reconciliation.selectedVersion ? reconciliation.externalMajorPackageUrl || null : null,
        externalTierCategory: !reconciliation.selectedVersion ? reconciliation.externalTierCategory || 'NONE' : 'NONE',
        externalFixRecordOnly: Boolean(!reconciliation.selectedVersion && reconciliation.externalFixRecordOnly),
        applyExternalFix: false
      };
    }

    if (input.action === 'portfolio-run') {
      if (!input.csvPath) throw new Error('csvPath is required for portfolio-run');
      const repoMap = input.repoMapPath
        ? JSON.parse(fs.readFileSync(path.resolve(workspaceDir, input.repoMapPath), 'utf8'))
        : {};
      const iqReportMap = input.iqReportMapPath
        ? JSON.parse(fs.readFileSync(path.resolve(workspaceDir, input.iqReportMapPath), 'utf8'))
        : {};
      const confluenceMap = input.confluenceMapPath
        ? JSON.parse(fs.readFileSync(path.resolve(workspaceDir, input.confluenceMapPath), 'utf8'))
        : {};
      const advisoryMap = input.advisoryMapPath
        ? JSON.parse(fs.readFileSync(path.resolve(workspaceDir, input.advisoryMapPath), 'utf8'))
        : {};
      const nexusVersionMap = input.nexusMapPath
        ? JSON.parse(fs.readFileSync(path.resolve(workspaceDir, input.nexusMapPath), 'utf8'))
        : {};
      const runtimeTrace = input.runtimeTracePath
        ? fs.readFileSync(path.resolve(workspaceDir, input.runtimeTracePath), 'utf8')
        : null;
      const res = await runParallelPortfolio({
        csvPath: path.resolve(workspaceDir, input.csvPath),
        repoMap,
        iqReportMap,
        confluenceMap,
        advisoryMap,
        allowLiveAdvisory: Boolean(input.allowLiveAdvisory),
        nexusUrl: input.nexusUrl || null,
        nexusUrls: input.nexusUrls || null,
        iqBaseUrl: input.iqBaseUrl || null,
        nexusVersionMap,
        verifyBuild: input.verifyBuild !== false,
        useWorktree: Boolean(input.useWorktree),
        enforceCooldown: input.enforceCooldown !== false,
        reserveRatio: input.reserveRatio != null ? Number(input.reserveRatio) : null,
        emitTieredPrPackages: Boolean(input.emitTieredPrPackages),
        workspaceOutputRoot: input.workspaceOutputRoot ? path.resolve(workspaceDir, input.workspaceOutputRoot) : null,
        enableNativeReachability: Boolean(input.enableNativeReachability),
        preferMinorOverVex: Boolean(input.preferMinorOverVex),
        runtimeTrace,
        workRoot: input.workRoot ? path.resolve(workspaceDir, input.workRoot) : undefined,
        outDir: path.resolve(workspaceDir, input.outDir || '.foss-remediator/portfolio'),
        concurrency: input.concurrency && input.concurrency !== 'auto' ? Number(input.concurrency) : 'auto',
        baseBranch: input.baseBranch || 'main',
        showProgress: input.showProgress !== false,
        minEolMonths: Number(input.minEolMonths ?? 3),
        runId: input.runId || null,
        applyQuickWins: input.applyQuickWins !== false,
        skipAggregate: Boolean(input.skipAggregate)
      });
      if (!res.aggregated) {
        return { runId: res.runId, aggregated: false, appResultsDir: res.appResultsDir, runLogPath: res.runLogPath || null, warnings: res.warnings };
      }
      return {
        runId: res.runId,
        aggregated: true,
        warnings: res.warnings,
        appResultsDir: res.appResultsDir,
        runLogPath: res.runLogPath || null,
        summary: {
          totalApps: res.metrics.totalApps,
          succeededApps: res.metrics.succeededApps,
          failedApps: res.metrics.failedApps,
          concurrency: res.metrics.concurrency,
          durationMs: res.metrics.durationMs,
          totalCves: res.metrics.totalCves,
          sharedCvesCount: (res.metrics.sharedCves || []).length,
          quarantinedTotal: res.metrics.quarantinedTotal,
          clearedTotal: res.metrics.clearedTotal,
          remainingTotal: res.metrics.remainingTotal,
          clearanceRatePct: res.metrics.clearanceRatePct,
          remainingByCriticality: res.metrics.remainingByCriticality
        },
        outputs: res.outputs
      };
    }

    if (input.action === 'portfolio-retry') {
      if (!input.csvPath) throw new Error('csvPath is required for portfolio-retry');
      const repoMap = input.repoMapPath
        ? JSON.parse(fs.readFileSync(path.resolve(workspaceDir, input.repoMapPath), 'utf8'))
        : {};
      return retryFailedPortfolioApps({
        csvPath: path.resolve(workspaceDir, input.csvPath),
        outDir: path.resolve(workspaceDir, input.outDir || '.foss-remediator/portfolio'),
        repoMap,
        concurrency: input.concurrency && input.concurrency !== 'auto' ? Number(input.concurrency) : 'auto',
        runId: input.runId || null,
        skipAggregate: Boolean(input.skipAggregate)
      });
    }

    if (input.action === 'portfolio-aggregate') {
      const outDir = path.resolve(workspaceDir, input.outDir || '.foss-remediator/portfolio');
      const repoDirs = (input.repoDirs || []).map((d) => path.resolve(workspaceDir, d));
      const res = aggregateSavedPortfolio({
        outDir,
        repoDirs,
        runId: input.runId || null
      });
      return {
        runId: res.runId,
        totalApps: res.metrics.totalApps,
        succeededApps: res.metrics.succeededApps,
        failedApps: res.metrics.failedApps,
        totalCves: res.metrics.totalCves,
        sharedCvesCount: (res.metrics.sharedCves || []).length,
        quarantinedTotal: res.metrics.quarantinedTotal,
        clearedTotal: res.metrics.clearedTotal,
        remainingTotal: res.metrics.remainingTotal,
        remainingByCriticality: res.metrics.remainingByCriticality,
        outputs: res.outputs
      };
    }

    if (input.action === 'single-run') {
      const dir = resolveDir(input.targetDir);
      const iqReportMap = input.iqReportMapPath
        ? JSON.parse(fs.readFileSync(path.resolve(workspaceDir, input.iqReportMapPath), 'utf8'))
        : {};
      const advisoryMap = input.advisoryMapPath
        ? JSON.parse(fs.readFileSync(path.resolve(workspaceDir, input.advisoryMapPath), 'utf8'))
        : {};
      const nexusVersionMap = input.nexusMapPath
        ? JSON.parse(fs.readFileSync(path.resolve(workspaceDir, input.nexusMapPath), 'utf8'))
        : {};
      const singleOut = await runSingleRepoDeterministicPipeline({
        repoDir: dir,
        branch: input.baseBranch || 'main',
        csvPath: input.csvPath ? path.resolve(workspaceDir, input.csvPath) : null,
        verifyBuild: input.verifyBuild !== false,
        applyQuickWins: input.applyQuickWins !== false,
        allowAutoCodemod: Boolean(input.allowAutoCodemod),
        allowLiveAdvisory: Boolean(input.allowLiveAdvisory),
        enforceCooldown: input.enforceCooldown !== false,
        emitTieredPrPackages: Boolean(input.emitTieredPrPackages),
        workspaceOutputRoot: input.workspaceOutputRoot ? path.resolve(workspaceDir, input.workspaceOutputRoot) : null,
        iqReportMap,
        iqBaseUrl: input.iqBaseUrl || process.env.SONATYPE_IQ_URL || null,
        advisoryMap,
        nexusVersionMap,
        nexusUrl: input.nexusUrl || null,
        nexusUrls: input.nexusUrls || process.env.NEXUS_URLS || null,
        minEolMonths: Number(input.minEolMonths || 3)
      });
      if (input.compact) {
        return {
          mode: singleOut.mode,
          tokensUsed: singleOut.tokensUsed,
          allClearedWithoutLlm: singleOut.allClearedWithoutLlm,
          skipAdversarialReview: singleOut.skipAdversarialReview,
          maxBlastScore: singleOut.maxBlastScore,
          ecosystem: singleOut.result?.ecosystem || null,
          buildStatus: singleOut.result?.buildStatus || null,
          buildVerified: Boolean(singleOut.result?.buildVerified),
          reviewReportPath: singleOut.result?.reviewReportPath || null,
          cvesSummary: (singleOut.result?.cves || []).map((c) => ({
            cveId: c.cveId,
            pkg: c.packageKey,
            track: c.track,
            status: c.status,
            cleared: Boolean(c.cleared),
            targetVersion: c.targetVersion || null
          })),
          codemodResults: singleOut.codemodResults,
          escalations: singleOut.escalations
        };
      }
      return singleOut;
    }

    const dir = resolveDir(input.targetDir);
    const det = await detectAdapter(dir);
    if (input.action === 'rescan') {
      if (!input.cveId) throw new Error('cveId is required for rescan');
      const cveId = String(input.cveId).toUpperCase();
      const inv = await det.adapter.inventory(dir, { skipMavenExec: Boolean(input.skipMavenExec) });
      const persisted = loadState(dir)?.cves?.[cveId] || {};
      const finding = normalizeScaInput([{ cveId, packageKey: persisted.packageKey }], {
        format: 'csv',
        repoInventory: inv,
        overlayDir: getStateDir(dir)
      })[0];
      const minFixed = finding.fixedVersions?.length ? [...finding.fixedVersions].sort(compareVersions)[0] : null;
      const cleared = !finding.installedVersion || (minFixed ? compareVersions(finding.installedVersion, minFixed) >= 0 : false);
      return {
        cveId,
        packageKey: finding.packageKey,
        installedVersion: finding.installedVersion || 'REMOVED',
        minFixedVersion: minFixed,
        cleared,
        coConsumers: inv.coConsumers?.[finding.packageKey] || []
      };
    }

    const repoMap = buildRepoMap(dir, { ecosystem: det.ecosystem, profile: det.profile });
    const inv = await det.adapter.inventory(dir, { skipMavenExec: Boolean(input.skipMavenExec) });
    const existingState = loadState(dir);
    const filterRepoUrl = input.repoUrl || existingState?.repoUrl || null;
    let rawInput;
    let format = 'auto';
    let iqSummary = null;
    if (input.csvPath) {
      const resolvedCsv = path.resolve(workspaceDir, input.csvPath);
      const parsed = parseCiCsvFile(resolvedCsv).rows;
      const scoped = filterRepoUrl ? parsed.filter((r) => r.repoUrl === filterRepoUrl) : parsed;
      const iqReportMap = input.iqReportMapPath
        ? JSON.parse(fs.readFileSync(path.resolve(workspaceDir, input.iqReportMapPath), 'utf8'))
        : {};
      const enriched = await enrichCsvRowsWithSonatypeIq(scoped, {
        iqReportMap,
        baseDir: path.dirname(resolvedCsv)
      });
      rawInput = enriched.rows;
      iqSummary = enriched.iqSummary;
      format = 'csv';
    } else {
      const reportFile = path.resolve(dir, input.scaReportPath || 'sca-report.json');
      rawInput = JSON.parse(fs.readFileSync(reportFile, 'utf8'));
    }

    const minEolMonths = input.minEolMonths ?? 3;
    if (!existingState) initSession(dir, { ecosystem: det.ecosystem, repoUrl: filterRepoUrl, policy: { minEolMonths } });
    const findings = normalizeScaInput(rawInput, { format, repoInventory: inv, overlayDir: getStateDir(dir) });
    // Backfill parent-managed Maven versions (`managed`) before track routing
    if (det.ecosystem === 'java-maven' && fs.existsSync(path.join(dir, 'pom.xml'))) {
      try {
        const effParent = resolveEffectivePomChain(fs.readFileSync(path.join(dir, 'pom.xml'), 'utf8'), { repoDir: dir });
        const mgd = new Map(
          Object.entries(effParent?.effectiveManagedVersions || {}).map(([k, v]) => [k.toLowerCase(), String(v).trim()])
        );
        for (const f of findings) {
          if ((!f.installedVersion || f.installedVersion === 'managed' || f.installedVersion === 'unknown') && f.packageKey) {
            const hit = mgd.get(String(f.packageKey).toLowerCase());
            if (hit) f.installedVersion = hit;
          }
        }
        if (effParent?.grandparents?.length && inv.bomGraph) {
          inv.bomGraph = { ...inv.bomGraph, grandparents: effParent.grandparents };
        }
      } catch {
        // non-fatal
      }
    }
    const triaged = [];
    const runtimeTrace = input.runtimeTracePath
      ? fs.readFileSync(path.resolve(workspaceDir, input.runtimeTracePath), 'utf8')
      : null;
    for (const f of findings) {
      const baseReach = await det.adapter.reachability(dir, f, { coConsumers: inv.coConsumers, bomGraph: inv.bomGraph || null });
      const reach = await enhanceReachabilityAsync({
        repoDir: dir,
        repoMap,
        ecosystem: det.ecosystem,
        finding: f,
        baseReachability: baseReach,
        inventory: inv,
        enableNativeTools: Boolean(input.enableNativeReachability),
        runtimeTrace
      });
      const route = classifyTrack(f, reach, {
        minEolMonths,
        preferMinorOverVex: Boolean(input.preferMinorOverVex)
      });
      const prevPhase = loadState(dir)?.cves?.[f.cveId]?.phase;
      registerCve(dir, {
        cveId: f.cveId,
        packageKey: f.packageKey,
        installedVersion: f.installedVersion,
        targetVersion: route.targetVersion,
        track: route.track,
        tier: route.tier,
        severity: f.severity || null,
        slaDueDate: f.slaDueDate || null,
        sonatypeIqReport: f.sonatypeIqReport || null,
        iqDetail: f.iqDetail || null,
        reachability: reach.status,
        rejectedImminentEol: route.rejectedImminentEol
      });
      if (!prevPhase || prevPhase === PHASES.IDLE) transitionPhase(dir, f.cveId, PHASES.TRIAGED);
      triaged.push({
        cveId: f.cveId,
        packageKey: f.packageKey,
        installedVersion: f.installedVersion,
        priorityScore: f.priorityScore,
        reachability: reach.status,
        ...route
      });
    }
    return { ecosystem: det.ecosystem, repoUrl: filterRepoUrl, resolutionSource: inv.resolutionSource, ...(iqSummary ? { iqSummary } : {}), triaged };
  }

  if (name === 'foss_impact') {
    const dir = resolveDir(input.targetDir);
    const cveId = String(input.cveId).toUpperCase();
    const det = await detectAdapter(dir);
    const repoMap = buildRepoMap(dir, { ecosystem: det.ecosystem, profile: det.profile });
    const inv = await det.adapter.inventory(dir, { skipMavenExec: Boolean(input.skipMavenExec) });
    const state = loadState(dir);
    const persisted = state?.cves?.[cveId] || {};
    const finding = normalizeScaInput(
      [{ cveId, packageKey: persisted.packageKey, installedVersion: persisted.installedVersion }],
      { format: 'csv', repoInventory: inv, overlayDir: getStateDir(dir) }
    )[0];
    const reach = await det.adapter.reachability(dir, finding, { coConsumers: inv.coConsumers });
    const route = classifyTrack(finding, reach, { minEolMonths: state?.policy?.minEolMonths ?? 3 });
    finding.targetVersion = persisted.targetVersion || route.targetVersion;

    if (input.action === 'reachability-packet') {
      return buildReachabilityTriagePacket({
        repoDir: dir,
        repoMap,
        ecosystem: det.ecosystem,
        finding,
        reachability: reach
      });
    }
    if (input.action === 'verify-reachability-dossier') {
      const dossier = input.payloadJson ? JSON.parse(input.payloadJson) : {};
      return verifySemanticExploitabilityDossier({ repoDir: dir, dossier });
    }
    if (input.action === 'track-e-blueprint') {
      return buildTrackEBlueprintPacket({
        repoDir: dir,
        repoMap,
        ecosystem: det.ecosystem,
        finding,
        reachability: reach
      });
    }

    if (persisted.track === TRACKS.NO_FIX_REMEDIATION_PLAN || route.track === TRACKS.NO_FIX_REMEDIATION_PLAN) {
      const prop = generateNoFixProposal({
        repoDir: dir,
        repoMap,
        finding,
        reachability: reach,
        failureDiagnostics: input.failureDiagnostics || null
      });
      if (state?.cves?.[cveId]?.phase === PHASES.TRIAGED) transitionPhase(dir, cveId, PHASES.PROPOSAL_READY);
      return { mode: 'NO_FIX_PROPOSAL', markdownPath: prop.markdownPath, jsonPath: prop.jsonPath, recommendedOption: prop.recommendedOption };
    }

    const imp = analyzeMajorUpgradeImpact({
      repoDir: dir,
      repoMap,
      finding,
      reachability: reach,
      apiDiffReport: input.apiDiffReport || null
    });
    if (state?.cves?.[cveId]?.phase === PHASES.TRIAGED) {
      transitionPhase(dir, cveId, PHASES.IMPACT_ASSESSED, { impactAssessed: true });
    }
    return { mode: 'MAJOR_IMPACT_DEEP_DIVE', ...imp };
  }

  if (name === 'foss_vex') {
    const dir = resolveDir(input.targetDir);
    const cveId = String(input.cveId).toUpperCase();
    const doc = createOpenVexDocument({
      productPurl: input.productPurl,
      cveId,
      status: input.status || 'not_affected',
      justification: input.justification || 'vulnerable_code_not_in_execute_path',
      impactStatement: input.impactStatement,
      evidenceRefs: input.evidenceRefs || []
    });
    const outPath = path.join(getStateDir(dir), 'evidence', cveId, `${cveId}.openvex.json`);
    writeOpenVexFile(outPath, doc);
    return { written: outPath, valid: true, document: doc };
  }

  if (name === 'foss_golden_master') {
    const dir = resolveDir(input.targetDir);
    if (input.action === 'capture') {
      const records = JSON.parse(input.recordsJson || '[]');
      const outPath = path.join(getStateDir(dir), 'golden-master', `${input.label || 'baseline'}.json`);
      return captureGoldenMaster(outPath, records);
    }
    const basePath = path.resolve(dir, input.baselinePath || '.foss-remediator/golden-master/baseline.json');
    const candPath = path.resolve(dir, input.candidatePath || '.foss-remediator/golden-master/candidate.json');
    if (input.action === 'triage-diff') {
      const state = loadState(dir);
      const cveId = input.cveId ? String(input.cveId).toUpperCase() : state?.activeCveId || null;
      const persisted = cveId ? state?.cves?.[cveId] || {} : {};
      return await triageGoldenMasterDiff({
        baselinePath: basePath,
        candidatePath: candPath,
        cveId,
        packageKey: persisted.packageKey || null,
        installedVersion: persisted.installedVersion || null,
        targetVersion: persisted.targetVersion || null,
        repoDir: dir
      });
    }
    if (input.action === 'verify-diff-triage') {
      const diffResult = diffGoldenMaster(basePath, candPath);
      const triage = input.payloadJson ? JSON.parse(input.payloadJson) : {};
      return verifyGoldenMasterDiffTriage({ diffResult, triage });
    }
    return diffGoldenMaster(basePath, candPath);
  }

  if (name === 'foss_audit') {
    const dir = resolveDir(input.targetDir);
    const state = loadState(dir);
    if (input.action === 'preflight') {
      return runEnvPreflight(dir, { writeGuide: true });
    }
    if (input.action === 'sdlc-context') {
      const confluenceMap = input.confluenceMapPath
        ? JSON.parse(fs.readFileSync(path.resolve(workspaceDir, input.confluenceMapPath), 'utf8'))
        : {};
      return loadSdlcContext(dir, {
        extraAgentMdPaths: input.agentMdPath ? [path.resolve(workspaceDir, input.agentMdPath)] : [],
        confluenceMap,
        fetchConfluence: Boolean(input.fetchConfluence)
      });
    }
    if (input.action === 'check-completion') {
      return evaluateSessionCompletion(dir);
    }
    if (input.action === 'checkpoint') {
      if (!input.cveId) throw new Error('cveId is required');
      const cp = createCheckpoint(dir, String(input.cveId).toUpperCase());
      return { cpPath: cp.cpPath, fileCount: Object.keys(cp.checkpoint.files).length };
    }
    if (input.action === 'rollback') {
      if (!input.checkpointPath) throw new Error('checkpointPath is required');
      const cp = JSON.parse(fs.readFileSync(path.resolve(dir, input.checkpointPath), 'utf8'));
      const rb = rollbackCheckpoint(dir, cp, state?.sealedBaselineFiles || []);
      const targetCve = String(input.cveId || state?.activeCveId || '').toUpperCase();
      if (state && targetCve && state.cves?.[targetCve]) {
        state.cves[targetCve].modifiedNonTestFiles = [];
        saveState(dir, state);
        try {
          transitionPhase(dir, targetCve, PHASES.PROPOSAL_READY);
        } catch {
          // keep phase
        }
      }
      return { ...rb, escalatedCve: targetCve || null };
    }
    if (input.action === 'blast-radius') {
      const cp = input.checkpointPath ? JSON.parse(fs.readFileSync(path.resolve(dir, input.checkpointPath), 'utf8')) : null;
      return measureBlastRadius(dir, {
        baselineSnapshot: cp ? cp.files : null,
        policy: state?.policy || { maxNonTestFiles: 5, maxNetLines: 150 },
        sealedBaselineFiles: state?.sealedBaselineFiles || [],
        sealedBaselineHashes: state?.sealedBaselineHashes || null
      });
    }
    if (input.action === 'ci-gate') {
      const payload = input.payloadJson ? JSON.parse(input.payloadJson) : {};
      let ledger = null;
      if (input.dbPath || input.dataDir) {
        ledger = openCyberLedger(input.dataDir ? resolveDir(input.dataDir) : null, {
          dbPath: input.dbPath ? resolveDir(input.dbPath) : null,
          ontologyDir: input.ontologyDir ? resolveDir(input.ontologyDir) : null
        });
      }
      try {
        return await evaluateCiBehavioralGate({
          repoDir: dir,
          cveIds: input.cveId ? [input.cveId] : payload.cveIds || null,
          minConfidence: Number(payload.minConfidence || 80),
          runBuildCheck: Boolean(payload.runBuildCheck),
          runExploitProof: payload.runExploitProof !== false,
          runMutationCheck: Boolean(payload.runMutationCheck),
          requireGoldenMasterForMajor: Boolean(payload.requireGoldenMasterForMajor),
          requireExploitProofForHighRisk: payload.requireExploitProofForHighRisk !== false,
          requireMutationKillForHighRisk: payload.requireMutationKillForHighRisk !== false,
          requireStructuredComments: Boolean(payload.requireStructuredComments),
          coveragePath: payload.coveragePath || null,
          ledger
        });
      } finally {
        ledger?.close?.();
      }
    }
    if (input.action === 'build-pass-feedback') {
      const payload = input.payloadJson ? JSON.parse(input.payloadJson) : {};
      const det = await detectAdapter(dir);
      const activeCves = Array.isArray(payload.activeCves)
        ? payload.activeCves
        : Object.values(state?.cves || {}).map((c) => ({
            cveId: c.cveId,
            packageKey: c.packageKey,
            installedVersion: c.installedVersion,
            targetVersion: c.targetVersion
          }));
      return buildPassFeedbackPacket({
        repoDir: dir,
        appName: payload.appName || path.basename(dir),
        ecosystem: payload.ecosystem || state?.ecosystem || det.ecosystem || 'unknown',
        passNumber: Number(payload.passNumber || 1),
        buildOutput: String(payload.buildOutput || ''),
        buildError: String(payload.buildError || ''),
        buildExitCode: payload.buildExitCode ?? 1,
        activeCves,
        verifiedCandidateMenu: payload.verifiedCandidateMenu || {},
        goldenDiffVerdict: payload.goldenDiffVerdict || null,
        priorPasses: payload.priorPasses || []
      });
    }
    if (input.action === 'validate-and-apply-pivot') {
      const payload = input.payloadJson ? JSON.parse(input.payloadJson) : {};
      const directive = payload.directive || payload;
      // Always require trusted on-disk OODA packet on live writes (prevents LLM candidate-menu forgery!)
      const oodaPacketPath = path.join(getStateDir(dir), 'evidence', 'OODA_STATE_PACKET.json');
      if (!fs.existsSync(oodaPacketPath) && !payload.dryRun) {
        return {
          applied: false,
          valid: false,
          blocked: true,
          violations: ['Missing trusted on-disk OODA_STATE_PACKET.json — cannot apply live pivot from untrusted payload.packet.']
        };
      }
      const packet = fs.existsSync(oodaPacketPath)
        ? JSON.parse(fs.readFileSync(oodaPacketPath, 'utf8'))
        : payload.packet || {};
      const fence = validateStrategyPivotDirective({
        directive,
        packet,
        sealedBaselineFiles: state?.sealedBaselineFiles || [],
        minEolMonths: state?.policy?.minEolMonths ?? 3
      });
      if (!fence.valid || payload.dryRun) {
        return { applied: false, ...fence };
      }
      // GR-001 check: require BASELINE_LOCKED or REMEDIATED before live edits when activeCve exists
      const activeCveForPivot = state?.activeCveId ? state.cves?.[state.activeCveId] : null;
      if (
        activeCveForPivot &&
        ![PHASES.BASELINE_LOCKED, PHASES.REMEDIATED, PHASES.VERIFIED].includes(activeCveForPivot.phase) &&
        ((directive.changes || []).length > 0 || (directive.fileEdits || []).length > 0)
      ) {
        return {
          applied: false,
          valid: false,
          blocked: true,
          rule: 'GR-001',
          violations: [`GR-001: Cannot apply live pivot while ${activeCveForPivot.cveId} is in phase ${activeCveForPivot.phase} (seal baseline first).`]
        };
      }
      // Validate every fileEdit path against GR-002 (sealed tests), GR-004 (secrets), GR-005 (<=5 files), GR-006 (.foss-remediator/)
      const sealedSet = new Set((state?.sealedBaselineFiles || []).map((f) => String(f).replace(/\\/g, '/').replace(/^\.\//, '')));
      const editViolations = [];
      const pivotEdits = Array.isArray(directive.fileEdits) ? directive.fileEdits : [];
      if (pivotEdits.length > 5) editViolations.push(`GR-005: Refusing ${pivotEdits.length} fileEdits (max 5).`);
      for (const fe of pivotEdits) {
        const rawP = String(fe?.path || '').trim();
        const normP = rawP.replace(/\\/g, '/').replace(/^\.\//, '');
        if (!normP || path.isAbsolute(rawP) || /(?:^|\/)\.\.(?:\/|$)/.test(normP)) {
          editViolations.push(`GR-005: Unsafe fileEdit path "${rawP}".`);
        } else if (sealedSet.has(normP)) {
          editViolations.push(`GR-002: Refusing to edit sealed baseline test "${normP}".`);
        } else if (/^\.foss-remediator\//i.test(normP)) {
          editViolations.push(`GR-006: Refusing to edit harness state file "${normP}".`);
        } else if (/(?:^|\/)\.env|\.(?:pem|key|jks|p12|pfx|keystore)|credentials|application-prod\.(?:properties|ya?ml)|secrets?\./i.test(normP)) {
          editViolations.push(`GR-004: Refusing to edit secret/config file "${normP}".`);
        }
      }
      if (editViolations.length > 0) {
        return { applied: false, valid: false, blocked: true, violations: editViolations };
      }
      const det = await detectAdapter(dir);
      const appliedChanges = [];
      for (const ch of directive.changes || []) {
        if (!ch.packageKey || !ch.targetVersion || !det?.adapter) continue;
        const r = await det.adapter.remediate(dir, {
          action: ch.action || 'UPDATE_VERSION',
          cveId: ch.cveId || input.cveId || 'OODA-PIVOT',
          packageKey: ch.packageKey,
          targetVersion: ch.targetVersion,
          temporaryComment: directive.rationale || fence.pivot
        });
        appliedChanges.push({ ...ch, result: r });
      }
      const appliedFileEdits = [];
      for (const fe of pivotEdits) {
        const abs = path.resolve(dir, fe.path);
        if (!fs.existsSync(abs)) continue;
        const prev = fs.readFileSync(abs, 'utf8');
        if (fe.target && typeof fe.replacement === 'string' && prev.includes(fe.target)) {
          fs.writeFileSync(abs, prev.replace(fe.target, fe.replacement), 'utf8');
          appliedFileEdits.push(fe.path);
        }
      }
      if (appliedFileEdits.length > 0 && state?.activeCveId && state.cves?.[state.activeCveId]) {
        const cveRec = state.cves[state.activeCveId];
        cveRec.modifiedNonTestFiles = Array.from(new Set([...(cveRec.modifiedNonTestFiles || []), ...appliedFileEdits]));
        saveState(dir, state);
      }
      return { applied: true, ...fence, appliedChanges, appliedFileEdits };
    }
    if (input.action === 'apply-recovery-hypothesis') {
      const payload = input.payloadJson ? JSON.parse(input.payloadJson) : {};
      const hypothesis = payload.hypothesis || payload;
      // Always require trusted on-disk BUILD_FAILURE_PACKET.json on live writes!
      const packetPath = path.join(getStateDir(dir), 'evidence', 'BUILD_FAILURE_PACKET.json');
      if (!fs.existsSync(packetPath) && !payload.dryRun) {
        return {
          applied: false,
          valid: false,
          blocked: true,
          violations: ['Missing trusted on-disk BUILD_FAILURE_PACKET.json — cannot apply live recovery from untrusted payload.packet.']
        };
      }
      const packet = fs.existsSync(packetPath)
        ? JSON.parse(fs.readFileSync(packetPath, 'utf8'))
        : payload.packet || {};
      const check = validateRecoveryHypothesis({
        hypothesis,
        packet,
        minEolMonths: state?.policy?.minEolMonths ?? 3
      });
      if (!check.valid || payload.dryRun) {
        return { applied: false, ...check };
      }
      const activeCveForRec = state?.activeCveId ? state.cves?.[state.activeCveId] : null;
      if (
        activeCveForRec &&
        ![PHASES.BASELINE_LOCKED, PHASES.REMEDIATED, PHASES.VERIFIED].includes(activeCveForRec.phase) &&
        ((hypothesis.changes || []).length > 0 || hypothesis.packageKey || (hypothesis.fileEdits || []).length > 0)
      ) {
        return {
          applied: false,
          valid: false,
          blocked: true,
          rule: 'GR-001',
          violations: [`GR-001: Cannot apply live recovery while ${activeCveForRec.cveId} is in phase ${activeCveForRec.phase} (seal baseline first).`]
        };
      }
      const det = await detectAdapter(dir);
      const changes = Array.isArray(hypothesis.changes)
        ? hypothesis.changes
        : hypothesis.packageKey && hypothesis.targetVersion
          ? [{ packageKey: hypothesis.packageKey, targetVersion: hypothesis.targetVersion }]
          : [];
      const appliedChanges = [];
      for (const ch of changes) {
        if (!ch.packageKey || !ch.targetVersion || !det?.adapter) continue;
        const r = await det.adapter.remediate(dir, {
          action: 'UPDATE_VERSION',
          cveId: ch.cveId || input.cveId || 'BUILD-RECOVERY',
          packageKey: ch.packageKey,
          targetVersion: ch.targetVersion,
          temporaryComment: hypothesis.rationale || hypothesis.action
        });
        appliedChanges.push({ ...ch, result: r });
      }
      const appliedFileEdits = [];
      // Only execute fileEdits when action is SURGICAL_CALLSITE_FIX (already validated by validateRecoveryHypothesis!)
      if (hypothesis.action === 'SURGICAL_CALLSITE_FIX') {
        const sealedSet = new Set((state?.sealedBaselineFiles || []).map((f) => String(f).replace(/\\/g, '/').replace(/^\.\//, '')));
        for (const fe of hypothesis.fileEdits || []) {
          const rawP = String(fe?.path || '').trim();
          const normP = rawP.replace(/\\/g, '/').replace(/^\.\//, '');
          if (!normP || path.isAbsolute(rawP) || /(?:^|\/)\.\.(?:\/|$)/.test(normP) || sealedSet.has(normP) || /^\.foss-remediator\//i.test(normP)) continue;
          const abs = path.resolve(dir, normP);
          if (!fs.existsSync(abs)) continue;
          const prev = fs.readFileSync(abs, 'utf8');
          if (fe.target && typeof fe.replacement === 'string' && prev.includes(fe.target)) {
            fs.writeFileSync(abs, prev.replace(fe.target, fe.replacement), 'utf8');
            appliedFileEdits.push(normP);
          }
        }
        if (appliedFileEdits.length > 0 && state?.activeCveId && state.cves?.[state.activeCveId]) {
          const cveRec = state.cves[state.activeCveId];
          cveRec.modifiedNonTestFiles = Array.from(new Set([...(cveRec.modifiedNonTestFiles || []), ...appliedFileEdits]));
          saveState(dir, state);
        }
      }
      return { applied: true, ...check, action: hypothesis.action, appliedChanges, appliedFileEdits };
    }
    if (input.action === 'codemod') {
      const payload = input.payloadJson ? JSON.parse(input.payloadJson) : {};
      const dryRun = Boolean(payload.dryRun);
      const det = await detectAdapter(dir);
      const cveKey = input.cveId ? String(input.cveId).toUpperCase() : payload.cveId ? String(payload.cveId).toUpperCase() : null;
      const cveEntry = cveKey ? state?.cves?.[cveKey] : null;
      let checkpointPath = null;
      if (!dryRun && cveEntry) {
        const lockedPhases = new Set([PHASES.BASELINE_LOCKED, PHASES.REMEDIATED, PHASES.VERIFIED, PHASES.EVIDENCE_READY]);
        if (!lockedPhases.has(cveEntry.phase)) {
          return {
            applied: false,
            blocked: true,
            rule: 'GR-001',
            reason: `Baseline is not locked for ${cveKey} (current phase: ${cveEntry.phase || 'IDLE'}). Seal baseline characterization tests via foss_test_gen(action: "verify-and-seal") before applying live codemods (or pass dryRun: true).`
          };
        }
      }
      if (!dryRun && payload.autoCheckpoint !== false) {
        try {
          const cp = createCheckpoint(dir, cveKey || 'codemod');
          checkpointPath = cp?.cpPath || cp?.checkpointPath || cp?.path || null;
        } catch {
          // non-fatal best-effort auto-checkpoint
        }
      }
      const storeDir = input.dataDir ? resolveDir(input.dataDir) : payload.dataDir ? resolveDir(payload.dataDir) : null;
      const explicitDbPath = input.dbPath ? resolveDir(input.dbPath) : payload.dbPath ? resolveDir(payload.dbPath) : null;
      const cmLedger =
        storeDir || explicitDbPath
          ? openCyberLedger(storeDir, { readonly: false, dbPath: explicitDbPath })
          : null;
      try {
        const cmRes = await executeDeterministicCodemod({
          repoDir: dir,
          ecosystem: payload.ecosystem || det.ecosystem,
          packageKey: payload.packageKey || cveEntry?.packageKey,
          installedVersion: payload.installedVersion || cveEntry?.installedVersion,
          targetVersion: payload.targetVersion || cveEntry?.targetVersion,
          cveId: cveKey,
          dryRun,
          ledger: cmLedger,
          playbookDir: payload.playbookDir ? resolveDir(payload.playbookDir) : null
        });
        return { ...cmRes, ...(checkpointPath ? { checkpointPath } : {}) };
      } finally {
        cmLedger?.close?.();
      }
    }
    if (input.action === 'verify-all') {
      const payload = input.payloadJson ? JSON.parse(input.payloadJson) : {};
      const det = await detectAdapter(dir);
      const cveId = input.cveId ? String(input.cveId).toUpperCase() : state?.activeCveId || null;
      const persisted = cveId ? state?.cves?.[cveId] || {} : {};

      // Oracle 1 + 3: Real native build, test suite, and dual-mode offline exploit/removal proof
      const t0 = Date.now();
      let build = null;
      if (payload.skipBuild) {
        build = { skipped: true, passed: false, status: 'BUILD_NOT_EXECUTED_UNVERIFIED' };
      } else {
        const v = await det.adapter.verify(dir, {
          verifyExploits: !payload.noExploits,
          activeWorkers: 1
        });
        const passed = Boolean(v?.compiled !== false && v?.testsPassed);
        const buildEvidence = {
          attempted: true,
          verified: passed,
          status: passed ? 'BUILD_PASSED' : 'BUILD_FAILED',
          exitCode: v?.exitCode ?? (passed ? 0 : 1),
          durationMs: Date.now() - t0,
          logPath: v?.logPath || v?.digest?.logPath || null,
          excerpt: typeof v?.digest === 'string' ? v.digest : v?.digest?.compact || ''
        };
        recordBuildVerification(dir, buildEvidence);
        build = {
          passed,
          compiled: v?.compiled !== false,
          testsPassed: Boolean(v?.testsPassed),
          exploitBlocked: Boolean(v?.exploitBlocked),
          exitCode: buildEvidence.exitCode,
          durationMs: buildEvidence.durationMs,
          logPath: buildEvidence.logPath
        };
      }

      // Oracle 2: Golden Master behavioral parity diff (if baseline & candidate exist)
      const gmBase = path.join(getStateDir(dir), 'golden-master', 'baseline.json');
      const gmCand = path.join(getStateDir(dir), 'golden-master', 'candidate.json');
      let goldenMaster = { checked: false, matched: true, diffCount: 0, hardBlockedCount: 0 };
      if (fs.existsSync(gmBase) && fs.existsSync(gmCand)) {
        const gmDiff = diffGoldenMaster(gmBase, gmCand);
        const triage = await triageGoldenMasterDiff({
          baselinePath: gmBase,
          candidatePath: gmCand,
          cveId,
          packageKey: persisted.packageKey || null,
          installedVersion: persisted.installedVersion || null,
          targetVersion: persisted.targetVersion || null,
          repoDir: dir
        });
        const hardBlockedList = triage.hardBlockedDiffs || triage.hardBlocked || [];
        goldenMaster = {
          checked: true,
          matched: gmDiff.matched,
          diffCount: (gmDiff.diffs || []).length,
          hardBlockedCount: hardBlockedList.length,
          hardBlockedSummary: hardBlockedList
            .map((d) => `${d.key || d.field || d.recordId || 'record'}: ${d.reason || d.classification || 'regression'}`)
            .slice(0, 6),
          verdict: triage.verdict
        };
      }

      // Oracle 4: Read-only post-fix SCA rescan against updated dependency manifest
      let scaRescan = { checked: false, cleared: null };
      if (cveId && persisted.packageKey) {
        const inv = await det.adapter.inventory(dir, { skipMavenExec: true });
        const finding = normalizeScaInput([{ cveId, packageKey: persisted.packageKey }], {
          format: 'csv',
          repoInventory: inv,
          overlayDir: getStateDir(dir)
        })[0];
        const minFixed = finding?.fixedVersions?.length
          ? [...finding.fixedVersions].sort(compareVersions)[0]
          : persisted.targetVersion || null;
        const cleared =
          !finding?.installedVersion ||
          (minFixed ? compareVersions(finding.installedVersion, minFixed) >= 0 : false);
        scaRescan = {
          checked: true,
          cveId,
          packageKey: persisted.packageKey,
          installedVersion: finding?.installedVersion || null,
          minFixed,
          cleared
        };
      }

      // Oracle 5: Blast-radius & GR-002 sealed baseline verification
      const blastRadius = measureBlastRadius(dir, {
        policy: state?.policy || { maxNonTestFiles: 5, maxNetLines: 150 },
        sealedBaselineFiles: state?.sealedBaselineFiles || []
      });

      // Optional Evidence Bundle & Human Review Report emission in the same composite call
      let evidence = null;
      if (payload.emitEvidence !== false) {
        let bundlePaths = null;
        if (cveId) {
          bundlePaths = writeEvidenceBundle(dir, cveId, {
            packageKey: persisted.packageKey,
            installedVersion: persisted.installedVersion,
            targetVersion: persisted.targetVersion,
            track: persisted.track,
            status: build?.passed && blastRadius.passed ? PHASES.EVIDENCE_READY : persisted.phase || PHASES.REMEDIATED,
            blastRadius,
            oracles: { build, goldenMaster, scaRescan },
            summary: payload.summary || `Composite 5-oracle verify-all completed (build=${build?.passed}, blast=${blastRadius.passed}).`
          });
        }
        const review = writeHumanReviewReport(dir, {
          blastRadius,
          buildStatus: build?.passed ? 'BUILD_PASSED' : build?.status || 'BUILD_FAILED',
          goldenMasterParity: goldenMaster
        });
        evidence = { ...(bundlePaths || {}), reportPath: review.reportPath };
      }

      const allOraclesPassed =
        Boolean(build?.passed) &&
        (!goldenMaster.checked || goldenMaster.hardBlockedCount === 0) &&
        (!scaRescan.checked || Boolean(scaRescan.cleared)) &&
        Boolean(blastRadius.passed);

      return {
        allOraclesPassed,
        ecosystem: det.ecosystem,
        cveId,
        build,
        goldenMaster,
        scaRescan,
        blastRadius,
        evidence
      };
    }
    if (input.action === 'bundle-evidence') {
      if (!input.cveId) throw new Error('cveId is required');
      const cveId = String(input.cveId).toUpperCase();
      const payload = JSON.parse(input.payloadJson || '{}');
      if (!payload.architecturalImpact) {
        try {
          const det = await detectAdapter(dir);
          const repoMap = buildRepoMap(dir, { ecosystem: det.ecosystem, profile: det.profile });
          const inv = await det.adapter.inventory(dir, { skipMavenExec: true });
          const persisted = state?.cves?.[cveId] || {};
          const finding = normalizeScaInput(
            [{ cveId, packageKey: payload.packageKey || persisted.packageKey, installedVersion: payload.installedVersion || persisted.installedVersion }],
            { format: 'csv', repoInventory: inv, overlayDir: getStateDir(dir) }
          )[0];
          const slice = queryDependencySlice(repoMap, {
            repoDir: dir,
            importPrefixes: finding.importPrefixes || [],
            symbolPatterns: finding.vulnerableSymbols || [],
            maxTokens: 1500
          });
          payload.architecturalImpact = computeArchitecturalImpact({
            repoMap,
            slice,
            reachability: payload.reachability || { status: persisted.reachability },
            finding,
            track: payload.track || persisted.track
          });
        } catch {
          // best-effort enrichment
        }
      }
      return writeEvidenceBundle(dir, cveId, payload);
    }
    if (input.action === 'session-summary') {
      const results = JSON.parse(input.payloadJson || '[]');
      return { summaryPath: writeSessionSummary(dir, results) };
    }
    if (input.action === 'human-review-report') {
      const payload = JSON.parse(input.payloadJson || '{}');
      let blastRadius = payload.blastRadius || null;
      if (!blastRadius) {
        try {
          blastRadius = measureBlastRadius(dir, {
            policy: state?.policy || { maxNonTestFiles: 5, maxNetLines: 150 },
            sealedBaselineFiles: state?.sealedBaselineFiles || []
          });
        } catch {
          blastRadius = null;
        }
      }
      // Cross-check state.buildVerification so untrusted caller payload cannot fabricate BUILD_PASSED (STOP-003)
      const persistedBv = state?.buildVerification || null;
      const safeBuildStatus =
        persistedBv?.status ||
        (payload.buildStatus && /^BUILD_PASSED/i.test(String(payload.buildStatus)) ? 'BUILD_NOT_EXECUTED_UNVERIFIED' : payload.buildStatus || null);
      return writeHumanReviewReport(dir, {
        blastRadius,
        buildStatus: safeBuildStatus,
        buildEvidence: persistedBv,
        buildDetail: payload.buildDetail || persistedBv?.detail || null,
        testVerificationSummary: payload.testVerificationSummary || null
      });
    }
    if (['ontology-bootstrap', 'ontology-certify', 'ontology-check-drift', 'record-sdlc-link'].includes(input.action)) {
      const payload = JSON.parse(input.payloadJson || '{}');
      const storeDir = input.dataDir ? resolveDir(input.dataDir) : payload.dataDir ? resolveDir(payload.dataDir) : null;
      const explicitDbPath = input.dbPath ? resolveDir(input.dbPath) : payload.dbPath ? resolveDir(payload.dbPath) : null;
      const explicitOntDir = input.ontologyDir ? resolveDir(input.ontologyDir) : payload.ontologyDir ? resolveDir(payload.ontologyDir) : null;
      const ledger = openCyberLedger(storeDir, { readonly: false, dbPath: explicitDbPath, ontologyDir: explicitOntDir });
      try {
        if (input.action === 'ontology-bootstrap') {
          const confluenceMap = input.confluenceMapPath
            ? JSON.parse(fs.readFileSync(path.resolve(workspaceDir, input.confluenceMapPath), 'utf8'))
            : payload.confluenceMap || {};
          return await runOntologyBootstrap({
            ledger,
            ontologyDir: ledger.ontologyDir,
            agentMdPath: input.agentMdPath ? path.resolve(workspaceDir, input.agentMdPath) : null,
            repoDir: dir,
            seedUrls: payload.seedUrls || [],
            seedPageIds: payload.seedPageIds || [],
            allowedSpaces: payload.allowedSpaces || [],
            region: payload.region || null,
            activePacks: payload.activePacks || null,
            ontologyVersion: payload.ontologyVersion || null,
            confluenceMcpCmd: payload.confluenceMcpCmd || process.env.CONFLUENCE_MCP_CMD || null,
            confluenceMap,
            llmCandidates: payload.llmCandidates || null,
            autoCertify: Boolean(payload.autoCertify),
            certifiedBy: payload.certifiedBy || 'opencode-scoped-bootstrap'
          });
        }
        if (input.action === 'ontology-certify') {
          return certifyOntologyDraft({
            ledger,
            ontologyDir: ledger.ontologyDir,
            draftPath: payload.draftPath ? path.resolve(workspaceDir, payload.draftPath) : null,
            certifiedBy: payload.certifiedBy || 'architect',
            gitCommit: payload.gitCommit || null
          });
        }
        if (input.action === 'ontology-check-drift') {
          const confluenceMap = input.confluenceMapPath
            ? JSON.parse(fs.readFileSync(path.resolve(workspaceDir, input.confluenceMapPath), 'utf8'))
            : payload.confluenceMap || {};
          return await checkOntologyDrift({
            ledger,
            ontologyDir: ledger.ontologyDir,
            confluenceMcpCmd: payload.confluenceMcpCmd || process.env.CONFLUENCE_MCP_CMD || null,
            confluenceMap
          });
        }
        if (input.action === 'record-sdlc-link') {
          return ledger.recordSdlcLink(payload);
        }
      } finally {
        ledger.close();
      }
    }
    if (['distill-codemod', 'draft-governance-brief', 'watchdog-inbox-push', 'triage-pr-comments'].includes(input.action)) {
      const payload = JSON.parse(input.payloadJson || '{}');
      const storeDir = input.dataDir ? resolveDir(input.dataDir) : payload.dataDir ? resolveDir(payload.dataDir) : null;
      const explicitDbPath = input.dbPath ? resolveDir(input.dbPath) : payload.dbPath ? resolveDir(payload.dbPath) : null;
      const ledger =
        storeDir || explicitDbPath
          ? openCyberLedger(storeDir, { readonly: false, dbPath: explicitDbPath })
          : null;
      try {
        if (input.action === 'distill-codemod') {
          return await verifyAndDistillCodemod({ ...payload, ledger });
        }
        if (input.action === 'draft-governance-brief') {
          return await draftGroundedGovernanceBrief({ ...payload, ledger });
        }
        if (input.action === 'watchdog-inbox-push') {
          if (!ledger) throw new Error('dataDir or dbPath is required for watchdog-inbox-push');
          return ledger.enqueueWatchdogControlPatch(payload);
        }
        if (input.action === 'triage-pr-comments') {
          return await classifyAndPlanPrReviewThreads({ ...payload, ledger });
        }
      } finally {
        ledger?.close?.();
      }
    }
    throw new Error(`Unsupported action: ${input.action}`);
  }

  if (name === 'foss_test_gen') {
    const dir = resolveDir(input.targetDir);
    const cveId = String(input.cveId).toUpperCase();
    const det = await detectAdapter(dir);
    const repoMap = buildRepoMap(dir, { ecosystem: det.ecosystem, profile: det.profile });
    const inv = await det.adapter.inventory(dir, { skipMavenExec: true });
    const state = loadState(dir);
    const persisted = state?.cves?.[cveId] || {};
    const finding = normalizeScaInput(
      [{ cveId, packageKey: persisted.packageKey, installedVersion: persisted.installedVersion }],
      { format: 'csv', repoInventory: inv, overlayDir: getStateDir(dir) }
    )[0];
    if (persisted.severity && !finding.severity) finding.severity = persisted.severity;
    if (persisted.cvss != null && finding.cvss == null) finding.cvss = persisted.cvss;
    if (persisted.kev) finding.kev = true;
    if (persisted.epss != null && finding.epss == null) finding.epss = persisted.epss;
    if (persisted.sonatypeIqReport && !finding.sonatypeIqReport) finding.sonatypeIqReport = persisted.sonatypeIqReport;
    if (persisted.iqDetail && !finding.iqDetail) finding.iqDetail = persisted.iqDetail;
    const reach = await det.adapter.reachability(dir, finding, { coConsumers: inv.coConsumers });
    const route = classifyTrack(finding, reach, { minEolMonths: state?.policy?.minEolMonths ?? 3 });
    const track = persisted.track || route.track;
    finding.targetVersion = persisted.targetVersion || route.targetVersion;

    const plan = generateTestPlan({
      repoDir: dir,
      repoMap,
      ecosystem: det.ecosystem,
      track,
      finding,
      reachability: reach,
      apiDiffReport: input.apiDiffReport || null
    });
    if (input.action === 'plan') return plan;
    if (input.action === 'synthesis-context') {
      let synthCtx = plan.synthesisContext;
      if (input.compact && synthCtx && typeof synthCtx === 'object') {
        // Strip ~3.8KB verbose TESTING_PRINCIPLES catalog prose on compact MCP calls (already saved on disk in TEST_SYNTHESIS_BRIEF.md!)
        const { testingPrinciplesBrief, ...restCtx } = synthCtx;
        synthCtx = {
          ...restCtx,
          testingPrinciplesSummary: testingPrinciplesBrief
            ? {
                principleCodes: testingPrinciplesBrief.principleCodes || [],
                requiresMutationCheck: Boolean(testingPrinciplesBrief.requiresMutationCheck),
                briefPath: plan.synthesisBriefMdPath || null
              }
            : null
        };
      }
      return {
        cveId,
        synthesisContextPath: plan.synthesisContextPath,
        synthesisBriefMdPath: plan.synthesisBriefMdPath,
        synthesisContext: synthCtx
      };
    }
    if (input.action === 'scaffold') {
      // Architecture Principle #10 (P3 / GR-010v2): Static test templates are strictly forbidden (zero backdoors!).
      return {
        cveId,
        ecosystem: det.ecosystem,
        mode: plan.mode,
        writtenFiles: [],
        blockedGenericScaffold: true,
        blockedStaticTemplate: true,
        briefPath: plan.synthesisBriefMdPath || null,
        synthesisContextPath: plan.synthesisContextPath || null,
        planMdPath: plan.planMdPath,
        reason:
          'Architecture Principle (P3 / GR-010v2): Static test templates are strictly forbidden. Synthesize 100% repo-specific tests via LLM (@foss-test-architect) using test-synthesis-context.json & TEST_SYNTHESIS_BRIEF.md, supplemented with structured developer rationale comments (CVE, Call-Site, Return-Contract, Failure-Mode, Principles, Rationale).'
      };
    }
    if (input.action === 'confidence') {
      return evaluateTestConfidence({
        repoDir: dir,
        repoMap,
        plan,
        threshold: Number(input.threshold || 80),
        testFiles: Array.isArray(input.files) && input.files.length > 0 ? input.files : null,
        strictMethodTraceability: input.strictMethodTraceability ?? null,
        forbidStaticTemplates: true,
        requireStructuredComments: Boolean(input.requireStructuredComments),
        coveragePath: input.coveragePath || null
      });
    }
    if (input.action === 'audit-quality') {
      const audit = auditTestSuiteQuality({
        repoDir: dir,
        repoMap,
        plan,
        testFiles: Array.isArray(input.files) && input.files.length > 0 ? input.files : null,
        strictMethodTraceability: input.strictMethodTraceability ?? Boolean(plan?.methodParamContext?.callSiteGraph?.length > 0),
        forbidStaticTemplates: true,
        requireStructuredComments: Boolean(input.requireStructuredComments)
      });
      if (input.enableMutationCheck) {
        const mutRes = await runCallSiteMutationCheck({
          repoDir: dir,
          methodParamContext: plan.methodParamContext,
          testProbe: async () => {
            const run = await det.adapter.characterize(dir);
            return { passed: Boolean(run?.passed), compiled: run?.compiled !== false, output: run?.output, error: run?.error };
          }
        });
        return { ...audit, mutationCheck: mutRes, passed: audit.passed && mutRes.passed };
      }
      return audit;
    }
    if (input.action === 'verify-and-seal') {
      const filesToSeal = Array.isArray(input.files) && input.files.length > 0 ? input.files : [];
      if (filesToSeal.length === 0) {
        throw new Error('files[] array is required for verify-and-seal');
      }
      const threshold = Number(input.threshold || 80);
      const strictTrace = input.strictMethodTraceability ?? Boolean(plan?.methodParamContext?.callSiteGraph?.length > 0);
      const conf = evaluateTestConfidence({
        repoDir: dir,
        repoMap,
        plan,
        threshold,
        testFiles: filesToSeal,
        strictMethodTraceability: strictTrace,
        forbidStaticTemplates: true,
        requireStructuredComments: Boolean(input.requireStructuredComments),
        coveragePath: input.coveragePath || null
      });
      if (!conf.qualityAudit.passed) {
        return { sealed: false, blockedBy: 'GR-010v2', confidence: conf, reason: conf.qualityAudit.summary };
      }
      if (!conf.ready) {
        return {
          sealed: false,
          blockedBy: 'CONFIDENCE_BELOW_THRESHOLD',
          confidence: conf,
          reason: `Confidence ${conf.confidenceScore}% < ${threshold}% (missing: ${conf.missingDimensions.join(', ')})`
        };
      }
      let baselineRun = null;
      if (input.runBaselineTests) {
        baselineRun = await det.adapter.characterize(dir);
        if (!baselineRun?.passed) {
          return {
            sealed: false,
            blockedBy: 'BASELINE_TESTS_FAILED',
            confidence: conf,
            baselineRun,
            reason: 'Baseline tests did not pass on unmodified code — fix test compilation/assertions before sealing.'
          };
        }
      }
      let mutationCheck = null;
      if (input.enableMutationCheck) {
        mutationCheck = await runCallSiteMutationCheck({
          repoDir: dir,
          methodParamContext: plan.methodParamContext,
          coverageEvidence: conf.behavioralParityMatrix?.nativeCoverage || null,
          testProbe: async () => {
            const run = await det.adapter.characterize(dir);
            return { passed: Boolean(run?.passed), compiled: run?.compiled !== false, output: run?.output, error: run?.error };
          }
        });
        if (!mutationCheck.passed) {
          return {
            sealed: false,
            blockedBy: 'P12_MUTATION_GATE',
            confidence: conf,
            mutationCheck,
            reason: mutationCheck.reason || 'P12 call-site mutation sensitivity gate failed.'
          };
        }
      }
      const sealedRes = sealBaselineFiles(dir, cveId, filesToSeal);
      // Persist mutation & behavioral parity evidence onto test-plan.json for CI gate consumption
      if (plan.planJsonPath && fs.existsSync(plan.planJsonPath)) {
        try {
          const existing = JSON.parse(fs.readFileSync(plan.planJsonPath, 'utf8'));
          existing.confidence = conf;
          existing.behavioralParityMatrix = conf.behavioralParityMatrix;
          if (mutationCheck) existing.mutationCheck = mutationCheck;
          fs.writeFileSync(plan.planJsonPath, JSON.stringify(existing, null, 2) + '\n', 'utf8');
        } catch {
          // ignore
        }
      }
      return {
        sealed: true,
        ...sealedRes,
        confidence: conf,
        baselineRun,
        mutationCheck
      };
    }
    throw new Error(`Unsupported action: ${input.action}`);
  }

  if (name === 'foss_agent_context') {
    const storeDir = input.dataDir ? resolveDir(input.dataDir) : null;
    const explicitDbPath = input.dbPath ? resolveDir(input.dbPath) : null;
    const ledger = openCyberLedger(storeDir, { readonly: true, dbPath: explicitDbPath });
    try {
      if (input.action === 'agent-context') {
        return ledger.getAgentSemanticContext({
          role: input.role || 'architect',
          applicationId: input.applicationId || null,
          cveId: input.cveId || null,
          limit: Number(input.limit || 25)
        });
      }
      if (input.action === 'method-exposure') {
        return ledger.getOrgLibraryMethodExposure({
          packageKey: input.packageKey || null,
          libraryMethod: input.libraryMethod || null,
          limit: Number(input.limit || 50)
        });
      }
      if (input.action === 'analysis-search') {
        return ledger.searchAnalysisFts({
          query: input.query || '',
          entityType: input.entityType || null,
          limit: Number(input.limit || 15)
        });
      }
      if (input.action === 'pass-history') {
        return ledger.getRemediationPassHistory({
          applicationId: input.applicationId || null,
          analysisId: input.analysisId || null,
          limit: Number(input.limit || 30)
        });
      }
      throw new Error(`Unsupported foss_agent_context action: ${input.action}`);
    } finally {
      ledger.close();
    }
  }

  if (name === 'foss_query') {
    if (input.action === 'list-tasks') {
      return { tasks: listCyberTasks() };
    }
    if (input.action === 'list-skills') {
      const dirs = Array.isArray(input.skillDirs) && input.skillDirs.length > 0
        ? input.skillDirs.map((d) => resolveDir(d))
        : [resolveDir('packages/foss-remediator-skill'), resolveDir('packages/skills')];
      return { skills: discoverMarkdownSkills(dirs) };
    }
    const storeDir = input.dataDir ? resolveDir(input.dataDir) : null;
    const explicitDbPath = input.dbPath ? resolveDir(input.dbPath) : null;
    const explicitOntDir = input.ontologyDir ? resolveDir(input.ontologyDir) : null;
    const ledger = openCyberLedger(storeDir, { readonly: true, dbPath: explicitDbPath, ontologyDir: explicitOntDir });
    try {
      const taskType = input.taskType || 'foss-remediation';
      if (input.action === 'app-breakdown') {
        const res = ledger.queryAppVulnerabilityBreakdown({
          snapshotDate: input.snapshotDate || null,
          taskType,
          applicationId: input.applicationId || null,
          orgUnit: input.orgUnit || null,
          ecosystem: input.ecosystem || null,
          minSeverity: input.minSeverity || null,
          onlyOpen: Boolean(input.onlyOpen),
          includeFindings: input.includeFindings !== false
        });
        if (String(input.format || '').toLowerCase() === 'markdown') {
          const markdown = renderAppVulnerabilityBreakdownMarkdown(res);
          return input.compact ? { format: 'markdown', snapshotDate: res.snapshotDate || null, markdown } : { ...res, markdown };
        }
        return res;
      }
      if (input.action === 'executive-kpis') {
        const res = ledger.queryExecutiveKpis({
          snapshotDate: input.snapshotDate || null,
          taskType,
          developersCount: input.developersCount != null ? Number(input.developersCount) : null,
          effectiveHoursPerDay: input.effectiveHoursPerDay != null ? Number(input.effectiveHoursPerDay) : 5.0
        });
        if (String(input.format || '').toLowerCase() === 'markdown') {
          const markdown = renderExecutiveKpiMarkdown(res);
          return input.compact ? { format: 'markdown', snapshotDate: res.snapshotDate || null, markdown } : { ...res, markdown };
        }
        return res;
      }
      if (input.action === 'latest-by-app') {
        return ledger.queryLatestByApp({
          taskType,
          applicationId: input.applicationId || null,
          orgUnit: input.orgUnit || null,
          minSeverity: input.minSeverity || null,
          onlyOpen: Boolean(input.onlyOpen)
        });
      }
      if (input.action === 'daily-diff') {
        return ledger.queryDailyDiff({
          snapshotDate: input.snapshotDate || null,
          compareDate: input.compareDate || null,
          taskType,
          applicationId: input.applicationId || null,
          diffType: input.diffType || null
        });
      }
      if (input.action === 'trend') {
        return ledger.queryTrend({
          taskType,
          applicationId: input.applicationId || null,
          orgUnit: input.orgUnit || null,
          days: Number(input.days || 30)
        });
      }
      if (input.action === 'search-cve') {
        return ledger.searchFindingAcrossOrg({
          findingId: input.findingId || input.cveId,
          snapshotDate: input.snapshotDate || null,
          taskType,
          onlyOpen: input.onlyOpen !== false
        });
      }
      if (input.action === 'ontology-schema') {
        return ledger.queryOntologySchema();
      }
      if (input.action === 'ontology-validate') {
        return ledger.validateOntology({
          snapshotDate: input.snapshotDate || null,
          jurisdiction: input.jurisdiction || 'HK-HKMA'
        });
      }
      if (input.action === 'bom-leverage') {
        return ledger.queryBomLeverage({ limit: Number(input.limit || 20) });
      }
      if (input.action === 'blast-graph') {
        return ledger.queryBlastGraph({
          findingId: input.findingId || input.cveId || null,
          packageKey: input.packageKey || null,
          maxDepth: Number(input.maxDepth || 6)
        });
      }
      if (input.action === 'toxic-combos') {
        return ledger.queryToxicCombos({ snapshotDate: input.snapshotDate || null });
      }
      if (input.action === 'regulatory-posture') {
        return ledger.queryRegulatoryPosture({
          jurisdiction: input.jurisdiction || 'HK-HKMA',
          snapshotDate: input.snapshotDate || null
        });
      }
      if (input.action === 'search-knowledge') {
        return ledger.searchKnowledge({
          query: input.query || '',
          docType: input.docType || null,
          ecosystem: input.ecosystem || null,
          jurisdiction: input.jurisdiction || null,
          limit: Number(input.limit || 10)
        });
      }
      if (input.action === 'canary-plan') {
        return ledger.queryCanaryPlan({
          snapshotDate: input.snapshotDate || null,
          onlyTrack: input.track || null
        });
      }
      if (input.action === 'endpoint-exposure') {
        return ledger.queryEndpointExposure({
          findingId: input.findingId || input.cveId || null,
          packageKey: input.packageKey || null
        });
      }
      if (input.action === 'simulate-upgrade') {
        return ledger.simulateUpgrade({
          packageKey: input.packageKey,
          targetVersion: input.targetVersion || null,
          snapshotDate: input.snapshotDate || null,
          jurisdiction: input.jurisdiction || 'HK-HKMA'
        });
      }
      if (input.action === 'repo-bundles') {
        return ledger.queryRepoBundles({
          snapshotDate: input.snapshotDate || null,
          taskType,
          repoSlug: input.repoSlug || null,
          gitRepoUrl: input.gitRepoUrl || null
        });
      }
      if (input.action === 'dlq-list') {
        return {
          items: ledger.listDeadLetters({
            status: input.status || 'PENDING_TRIAGE',
            taskType,
            snapshotDate: input.snapshotDate || null,
            failurePattern: input.failurePattern || null,
            applicationId: input.applicationId || null
          })
        };
      }
      if (input.action === 'dlq-stats') {
        return ledger.getDeadLetterStats({ taskType });
      }
      if (input.action === 'dlq-clusters') {
        return {
          clusters: ledger.getDlqClusterTriagePackets({
            status: input.status || 'PENDING_TRIAGE',
            taskType,
            maxClusters: Number(input.limit || 10)
          })
        };
      }
      if (input.action === 'workflow-status') {
        return ledger.getWorkflowStatus(input.workflowId || null) || { workflows: ledger.listWorkflows({ taskType }) };
      }
      if (input.action === 'agent-context') {
        return ledger.getAgentSemanticContext({
          role: input.role || 'architect',
          applicationId: input.applicationId || null,
          cveId: input.cveId || null,
          limit: Number(input.limit || 25)
        });
      }
      if (input.action === 'method-exposure') {
        return ledger.getOrgLibraryMethodExposure({
          packageKey: input.packageKey || null,
          libraryMethod: input.libraryMethod || null,
          limit: Number(input.limit || 50)
        });
      }
      if (input.action === 'analysis-search') {
        return ledger.searchAnalysisFts({
          query: input.query || '',
          entityType: input.entityType || null,
          limit: Number(input.limit || 15)
        });
      }
      if (input.action === 'pass-history') {
        return ledger.getRemediationPassHistory({
          applicationId: input.applicationId || null,
          analysisId: input.analysisId || null,
          limit: Number(input.limit || 30)
        });
      }
      if (input.action === 'value-streams') {
        return ledger.queryValueStreamStatus({
          snapshotDate: input.snapshotDate || null,
          taskType
        });
      }
      if (input.action === 'schema-reconcile-packet' || input.action === 'apply-schema-reconciliation') {
        const targetDb = explicitDbPath || ledger.dbPath;
        const roDb = new DatabaseSync(targetDb, { readOnly: true });
        applySotaSqlitePragmas(roDb, { readonly: true });
        try {
          const explicitPlan =
            input.action === 'apply-schema-reconciliation' && input.planJson
              ? JSON.parse(input.planJson)
              : null;
          return await reconcileSqliteSchema(roDb, {
            dbPath: targetDb,
            readonly: true,
            explicitPlan,
            useCache: input.action !== 'schema-reconcile-packet'
          });
        } finally {
          roDb.close();
        }
      }
      if (input.action === 'memory-stats') {
        return ledger.memory.getMemoryStats();
      }
      if (input.action === 'strategy-leaderboard') {
        return {
          strategies: ledger.memory.getStrategyLeaderboard({
            limit: Number(input.limit || 20),
            scope: input.scope || null,
            status: input.status || null
          })
        };
      }
      if (input.action === 'db-health') {
        return ledger.inspectDatabaseHealth({
          snapshotDate: input.snapshotDate || null,
          taskType
        });
      }
      if (input.action === 'dashboard-context') {
        const targetDb = explicitDbPath || ledger.dbPath;
        const richCtx = await extractRichSqliteDashboardContext(targetDb, {
          snapshotDate: input.snapshotDate || null,
          taskType,
          filterEcosystem: input.ecosystem || null,
          minSeverity: input.minSeverity || null,
          onlyOpen: Boolean(input.onlyOpen),
          valueStreamMapPath: input.valueStreamMapPath ? resolveDir(input.valueStreamMapPath) : null,
          ragPolicyPath: input.ragPolicyPath ? resolveDir(input.ragPolicyPath) : null
        });
        return buildDashboardGenerationPacket({
          richContext: richCtx,
          userPrompt: input.userPrompt || 'Generate a tailored senior dashboard HTML from SQLite context',
          outputMode: input.outputMode === 'custom-html' ? 'custom-html' : 'spec'
        });
      }
      if (input.action === 'dashboard-generate') {
        const targetDb = explicitDbPath || ledger.dbPath;
        const specObj = input.specJson ? JSON.parse(input.specJson) : null;
        const outFile = input.outPath
          ? resolveDir(input.outPath)
          : path.join(path.dirname(targetDb), `DASHBOARD_${input.preset || specObj?.preset || 'custom'}.html`);
        return await generateDashboardFromSqlite({
          dbPath: targetDb,
          outPath: outFile,
          preset: input.preset || specObj?.preset || 'executive',
          spec: specObj,
          customHtml: input.customHtml || null,
          theme: input.theme || null,
          title: input.title || null,
          snapshotDate: input.snapshotDate || null,
          taskType,
          filterEcosystem: input.ecosystem || null,
          minSeverity: input.minSeverity || null,
          onlyOpen: Boolean(input.onlyOpen),
          valueStreamMapPath: input.valueStreamMapPath ? resolveDir(input.valueStreamMapPath) : null,
          ragPolicyPath: input.ragPolicyPath ? resolveDir(input.ragPolicyPath) : null
        });
      }
      throw new Error(`Unsupported foss_query action: ${input.action}`);
    } finally {
      ledger.close();
    }
  }

  throw new Error(`Unknown FOSS tool: ${name}`);
}
