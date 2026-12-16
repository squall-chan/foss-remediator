import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { openCyberLedger } from '../lib/ledger-store.mjs';
import { runDailyCyberOrgScan } from '../lib/cyber-core.mjs';
import { defaultAppWorker } from '../lib/portfolio-orchestrator.mjs';
import { buildPortfolioExecutionPlan } from '../lib/portfolio-scheduler.mjs';
import {
  getPreRemediationContext,
  resolveOntologyWeaknessSafety,
  seedSchedulerFromGraph
} from '../core/intelligence/graph-advisor.mjs';
import { enhanceReachability } from '../lib/native-reachability.mjs';
import { upsertCurrentEdge, upsertGraphNode } from '../core/intelligence/cyber-ontology.mjs';
import { validateMarkdownFormat } from '../lib/markdown-lint.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '../..');

function mkTmp(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('cl-1 (#1): Confluence-certified ApprovedReplacementLibrary (REPLACES edge) is auto-injected as Option 1 in Track E proposal', async () => {
  const tmp = mkTmp('foss-cl1-replaces-');
  const mountedDb = path.join(tmp, 'mounted-hk', 'cyber-ledger.sqlite');
  const workRoot = path.join(tmp, 'work');

  const reactRepo = path.join(tmp, 'react-app');
  fs.cpSync(path.join(ROOT, 'examples', 'react-remittance-portal'), reactRepo, {
    recursive: true,
    filter: (s) => !s.includes('.foss-remediator') && !s.includes('node_modules')
  });

  // Certify Confluence-bootstrapped bank replacement for url-regex (Track E no-fix CVE-2020-7661)
  const setupLedger = openCyberLedger(null, { dbPath: mountedDb });
  try {
    setupLedger.certifyOntology(
      {
        ontologyVersion: '1.0.0-hk',
        region: 'HK',
        activePacks: ['GLOBAL-CORE', 'HK-HKMA'],
        approvedReplacements: [
          {
            deprecatedPkg: 'pkg:npm/url-regex',
            approvedPkg: 'pkg:npm/validator',
            notes: 'HK Bank Digital Channels standard URL validator',
            provenance: { source: 'confluence', pageId: '10202', pageVersion: 9 }
          }
        ]
      },
      { certifiedBy: 'hk-architect' }
    );
  } finally {
    setupLedger.close();
  }

  // Run daily scan -> Track E proposal MUST automatically recommend `pkg:npm/validator` with Confluence citation!
  const res = await runDailyCyberOrgScan({
    apps: [{ git_repo_url: 'https://git.bank.internal/hk/portal.git', application_id: 'hk-portal-react', region: 'HK', tier: 1 }],
    repoMap: { 'https://git.bank.internal/hk/portal.git': reactRepo },
    dbPath: mountedDb,
    workRoot,
    snapshotDate: '2026-12-16',
    iqEvalMap: {
      'hk-portal-react': {
        reportId: 'iq-cl1',
        components: [
          {
            packageUrl: 'pkg:npm/url-regex@5.0.0',
            componentIdentifier: { format: 'npm', coordinates: { packageId: 'url-regex', version: '5.0.0' } },
            securityData: { securityIssues: [{ reference: 'CVE-2020-7661', severity: 7.5 }] }
          }
        ]
      }
    },
    offline: true,
    baselineProbe: async () => ({ passed: true, exitCode: 0, output: 'ok' }),
    postBuildProbe: async () => ({ passed: true, exitCode: 0, output: 'ok' })
  });

  const finding = res.apps[0].cves.find((c) => c.cveId === 'CVE-2020-7661');
  assert.ok(finding, 'Track E finding must be recorded');
  assert.equal(finding.graphIntelligence?.bankApprovedAlt?.approvedPkg, 'pkg:npm/validator');
  assert.ok(finding.proposalPath && fs.existsSync(finding.proposalPath));
  const proposalMd = fs.readFileSync(finding.proposalPath, 'utf8');
  assert.ok(proposalMd.includes('pkg:npm/validator'), 'Track E Option 1 must promote Confluence-certified bank replacement');
  assert.ok(proposalMd.includes('Confluence page:10202 v9'), 'Track E proposal must include exact Confluence provenance');
  assert.equal(validateMarkdownFormat(proposalMd).valid, true);
});

test('cl-2 (#2): Active WAIVED_BY waiver & OPEN PR short-circuit redundant patching, expired waiver auto-reopens, and Parent BOM Jira attaches', async () => {
  const tmp = mkTmp('foss-cl2-shortcircuit-');
  const mountedDb = path.join(tmp, 'mounted-hk', 'cyber-ledger.sqlite');
  const javaRepo = path.join(tmp, 'java-app');
  fs.cpSync(path.join(ROOT, 'examples', 'java-springboot-remittance'), javaRepo, {
    recursive: true,
    filter: (s) => !s.includes('.foss-remediator') && !s.includes('target')
  });

  const ledger = openCyberLedger(null, { dbPath: mountedDb });
  try {
    // Seed active unexpired waiver for CVE-2022-42889 (expires 2027-01-31)
    ledger.recordSdlcLink({
      applicationId: 'hk-remit-svc',
      findingId: 'CVE-2022-42889',
      waiverId: 'WAIVER-HK-ACTIVE',
      waiverExpiryDate: '2027-01-31',
      snapshotDate: '2026-12-16'
    });
    // Seed OPEN PR for CVE-2022-1471 -> should short-circuit as PR_IN_FLIGHT
    ledger.recordSdlcLink({
      applicationId: 'hk-remit-svc',
      findingId: 'CVE-2022-1471',
      prUrl: 'https://git.bank.internal/hk/remit/pull/42',
      prState: 'OPEN',
      prAuthor: 'dev-bob',
      snapshotDate: '2026-12-16'
    });
    // Seed EXPIRED waiver for CVE-2016-1000027 (expired 2026-12-01 < 2026-12-16 -> MUST NOT short-circuit!)
    ledger.recordSdlcLink({
      applicationId: 'hk-remit-svc',
      findingId: 'CVE-2016-1000027',
      waiverId: 'WAIVER-HK-EXPIRED',
      waiverExpiryDate: '2026-12-01',
      snapshotDate: '2026-12-16'
    });
    // Seed CorpParentBOM Platform Engineering Jira escalation ticket inherited by hk-remit-svc
    upsertGraphNode(ledger.db, { nodeId: 'comp:pkg:maven/com.bank.hk/parent@2.4.0', nodeType: 'CorpParentBOM', label: 'com.bank.hk:parent@2.4.0' });
    upsertGraphNode(ledger.db, { nodeId: 'jira:HKSEC-900', nodeType: 'JiraIssue', label: 'HKSEC-900', props: { jiraKey: 'HKSEC-900', status: 'IN_PROGRESS' } });
    upsertCurrentEdge(ledger.db, { srcId: 'app:hk-remit-svc', dstId: 'comp:pkg:maven/com.bank.hk/parent@2.4.0', relType: 'INHERITS_PARENT', snapshotDate: '2026-12-16' });
    upsertCurrentEdge(ledger.db, { srcId: 'comp:pkg:maven/com.bank.hk/parent@2.4.0', dstId: 'jira:HKSEC-900', relType: 'TRACKED_BY', snapshotDate: '2026-12-16' });

    const res = await defaultAppWorker({
      repoUrl: 'https://git.bank.internal/hk/remit.git',
      appName: 'hk-remit-svc',
      applicationId: 'hk-remit-svc',
      repoDir: javaRepo,
      branch: 'main',
      referenceDate: '2026-12-16',
      ledger,
      offline: true,
      verifyBuild: false,
      rows: [
        { cveId: 'CVE-2022-42889', packageKey: 'org.apache.commons:commons-text', installedVersion: '1.9', severity: 'CRITICAL' },
        { cveId: 'CVE-2022-1471', packageKey: 'org.yaml:snakeyaml', installedVersion: '1.33', severity: 'CRITICAL' },
        { cveId: 'CVE-2016-1000027', packageKey: 'org.springframework:spring-web', installedVersion: '5.3.20', severity: 'CRITICAL' }
      ]
    });

    const waived = res.cves.find((c) => c.cveId === 'CVE-2022-42889');
    const inFlight = res.cves.find((c) => c.cveId === 'CVE-2022-1471');
    const expired = res.cves.find((c) => c.cveId === 'CVE-2016-1000027');

    assert.equal(waived.status, 'DEFERRED_ACTIVE_WAIVER', 'Active unexpired waiver must short-circuit patching');
    assert.equal(inFlight.status, 'PR_IN_FLIGHT', 'Already-open PR must short-circuit duplicate patching');
    assert.notEqual(expired.status, 'DEFERRED_ACTIVE_WAIVER', 'Expired waiver MUST auto-reopen remediation');
    assert.equal(expired.graphIntelligence?.expiredWaiver?.waiverId, 'WAIVER-HK-EXPIRED');
    assert.equal(expired.graphIntelligence?.existingJira?.jiraKey, 'HKSEC-900', 'Inherited CorpParentBOM Platform Jira ticket must attach automatically');
    assert.equal(expired.graphIntelligence?.existingJira?.scope, 'PARENT_BOM_ESCALATION');
  } finally {
    ledger.close();
  }
});

test('cl-3 (#3): O(1) Ontology closure (HighRiskRuntimeWeakness) blocks static-only Track A OpenVEX and injects MITRE D3FEND countermeasure', () => {
  const tmp = mkTmp('foss-cl3-ontology-reach-');
  const dbPath = path.join(tmp, 'ont.sqlite');
  const repoDir = path.join(tmp, 'sample-repo');
  fs.mkdirSync(repoDir, { recursive: true });

  const ledger = openCyberLedger(null, { dbPath });
  try {
    // CWE-917 (Expression Language Injection -> InjectionWeakness -> HighRiskRuntimeWeakness)
    const safety = resolveOntologyWeaknessSafety(ledger.db, { cweId: 'CWE-917' });
    assert.equal(safety.weaknessClass, 'InjectionWeakness');
    assert.equal(safety.isHighRiskRuntimeWeakness, true);
    assert.equal(safety.forbidsStaticOnlyOpenVex, true);
    assert.ok(safety.d3fendCountermeasure.includes('D3-IV'));

    // Even when static scan found 0 symbol matches on an imported package, Ontology closure blocks static-only OpenVEX!
    const reach = enhanceReachability({
      repoDir,
      ecosystem: 'java-maven',
      finding: { cveId: 'CVE-2026-12345', packageKey: 'org.example:expr-lib', installedVersion: '1.0.0', kev: false },
      baseReachability: { status: 'UNREACHABLE', packageReferenceCount: 2, symbolMatchCount: 0, transitiveDependents: 0, evidence: [] },
      ontologySafety: safety
    });
    assert.equal(reach.vexEligible, false, 'Ontology HighRiskRuntimeWeakness must forbid STATIC_ONLY_OPENVEX without Layer-5 runtime trace');
    assert.equal(reach.verdictLevel, 'STATICALLY_UNREACHABLE_REQUIRES_VERIFICATION');
    assert.ok(reach.failClosedReasons.some((r) => r.includes('Ontology closure') && r.includes('CWE-917')));
  } finally {
    ledger.close();
  }
});

test('cl-4 (#4): Graph-seeded remote DAG orders Wave 0 Parent BOM -> Wave 1 Consumer with 0 local files on disk and ranks Tier-1 + Toxic-Combo first', () => {
  const tmp = mkTmp('foss-cl4-remote-dag-');
  const dbPath = path.join(tmp, 'dag.sqlite');
  const ledger = openCyberLedger(null, { dbPath });
  try {
    // Persist remote topology in SQLite (NO local pom.xml files exist for these repos!)
    ledger.upsertAppResult({
      runId: 'r0',
      snapshotDate: '2026-12-15',
      taskType: 'foss-remediation',
      app: { applicationId: 'hk-base-parent', appName: 'hk-base-parent', gitRepoUrl: 'https://git.remote/hk-base-parent.git', tier: 2, findings: [] }
    });
    ledger.upsertAppResult({
      runId: 'r0',
      snapshotDate: '2026-12-15',
      taskType: 'foss-remediation',
      app: {
        applicationId: 'hk-remit-consumer',
        appName: 'hk-remit-consumer',
        gitRepoUrl: 'https://git.remote/hk-remit-consumer.git',
        tier: 2,
        parentBoms: [{ packageKey: 'com.bank.hk:hk-base-parent', version: '2.4.0', ownership: 'CORPORATE' }],
        findings: []
      }
    });
    ledger.upsertAppResult({
      runId: 'r0',
      snapshotDate: '2026-12-15',
      taskType: 'foss-remediation',
      app: {
        applicationId: 'hk-fps-tier1',
        appName: 'hk-fps-tier1',
        gitRepoUrl: 'https://git.remote/hk-fps-tier1.git',
        tier: 1,
        findings: [{ findingId: 'CVE-2022-1471', severity: 'CRITICAL', cleared: false }]
      }
    });
    ledger.upsertAppResult({
      runId: 'r0',
      snapshotDate: '2026-12-15',
      taskType: 'foss-remediation',
      app: { applicationId: 'hk-reporting-tier3', appName: 'hk-reporting-tier3', gitRepoUrl: 'https://git.remote/hk-reporting-tier3.git', tier: 3, findings: [] }
    });

    const entries = [
      { repoUrl: 'hk-reporting-tier3', appName: 'hk-reporting-tier3', repoDir: null, appEntry: { applicationId: 'hk-reporting-tier3', tier: 3 } },
      { repoUrl: 'hk-remit-consumer', appName: 'hk-remit-consumer', repoDir: null, appEntry: { applicationId: 'hk-remit-consumer', tier: 2 } },
      { repoUrl: 'hk-fps-tier1', appName: 'hk-fps-tier1', repoDir: null, appEntry: { applicationId: 'hk-fps-tier1', tier: 1 } },
      { repoUrl: 'hk-base-parent', appName: 'hk-base-parent', repoDir: null, appEntry: { applicationId: 'hk-base-parent', tier: 2 } }
    ];

    const graphSeed = seedSchedulerFromGraph(ledger, entries, { snapshotDate: '2026-12-15' });
    assert.equal(graphSeed.seededEdgeCount, 1, 'Must seed hk-base-parent -> hk-remit-consumer edge purely from SQLite');

    const plan = buildPortfolioExecutionPlan(entries, { graphSeed });
    assert.equal(plan.strategy, 'ADAPTIVE_DAG_WAVES');
    assert.equal(plan.totalWaves, 2);
    // Wave 0 must contain hk-base-parent first (critical path=1), then hk-fps-tier1 BEFORE hk-reporting-tier3!
    const w0Names = plan.waves[0].repos.map((r) => r.appName);
    const w1Names = plan.waves[1].repos.map((r) => r.appName);
    assert.equal(w0Names[0], 'hk-base-parent');
    assert.ok(w0Names.indexOf('hk-fps-tier1') < w0Names.indexOf('hk-reporting-tier3'), 'Tier-1 CriticalOperationAsset must be prioritized before Tier-3');
    assert.deepEqual(w1Names, ['hk-remit-consumer']);
  } finally {
    ledger.close();
  }
});

test('cl-5 (#5): Closed-loop Learn-Before-Patch saves green-build VerifiedPlaybook from Squad #1 and recalls it + build repair hint for Squad #2', async () => {
  const tmp = mkTmp('foss-cl5-learn-loop-');
  const mountedDb = path.join(tmp, 'mounted-hk', 'cyber-ledger.sqlite');
  const workRoot = path.join(tmp, 'work');

  const javaRepo1 = path.join(tmp, 'java-squad1');
  const javaRepo2 = path.join(tmp, 'java-squad2');
  for (const dst of [javaRepo1, javaRepo2]) {
    fs.cpSync(path.join(ROOT, 'examples', 'java-springboot-remittance'), dst, {
      recursive: true,
      filter: (s) => !s.includes('.foss-remediator') && !s.includes('target')
    });
  }

  const iqCommons = {
    reportId: 'iq-commons',
    components: [
      {
        packageUrl: 'pkg:maven/org.apache.commons/commons-text@1.9',
        componentIdentifier: { format: 'maven', coordinates: { groupId: 'org.apache.commons', artifactId: 'commons-text', version: '1.9' } },
        securityData: { securityIssues: [{ reference: 'CVE-2022-42889', severity: 9.8, cwe: 'CWE-94' }] },
        remediation: { versionChanges: [{ type: 'next-no-violations', data: { component: { componentIdentifier: { coordinates: { version: '1.10.0' } } } } }] }
      }
    ]
  };

  // Squad #1 runs and passes REAL build verification -> automatically learns VerifiedPlaybook into SQLite FTS5!
  const run1 = await runDailyCyberOrgScan({
    apps: [{ git_repo_url: 'https://git.bank.internal/hk/squad1.git', application_id: 'hk-squad1-svc', region: 'HK', tier: 2 }],
    repoMap: { 'https://git.bank.internal/hk/squad1.git': javaRepo1 },
    dbPath: mountedDb,
    workRoot,
    snapshotDate: '2026-12-15',
    iqEvalMap: { 'hk-squad1-svc': iqCommons },
    offline: true,
    baselineProbe: async () => ({ passed: true, exitCode: 0, output: 'ok' }),
    postBuildProbe: async () => ({ passed: true, exitCode: 0, output: '33 tests passed' })
  });
  assert.ok(run1.apps[0].learnedPlaybooks.length >= 1, 'Green verified build must record VerifiedPlaybook into SQLite');

  // Squad #2 hits the exact same CVE next day (and simulates a build failure mentioning commons-text) ->
  // automatically recalls Squad #1's verified playbook AND surfaces build repair hint!
  const run2 = await runDailyCyberOrgScan({
    apps: [{ git_repo_url: 'https://git.bank.internal/hk/squad2.git', application_id: 'hk-squad2-svc', region: 'HK', tier: 1 }],
    repoMap: { 'https://git.bank.internal/hk/squad2.git': javaRepo2 },
    dbPath: mountedDb,
    workRoot,
    snapshotDate: '2026-12-16',
    iqEvalMap: { 'hk-squad2-svc': iqCommons },
    offline: true,
    baselineProbe: async () => ({ passed: true, exitCode: 0, output: 'ok' }),
    postBuildProbe: async () => ({ passed: false, exitCode: 1, error: 'Compilation error in commons-text 1.10.0 CVE-2022-42889 test' })
  });

  const squad2Cve = run2.apps[0].cves.find((c) => c.cveId === 'CVE-2022-42889');
  assert.ok(squad2Cve.graphIntelligence?.verifiedPlaybooks?.length >= 1, 'Squad #2 must recall Squad #1 verified playbook from SQLite FTS5');
  assert.ok(run2.apps[0].buildRepairHints.length >= 1, 'Failing build must receive repair hint from SQLite FTS5');
});

test('cl-6 (#6, #7, #8): Tier 2 Canary-First Cohort Plan, Endpoint Exposure Subgraph, and What-If Upgrade Simulator via CLI & read-only MCP', async () => {
  const tmp = mkTmp('foss-cl6-tier2-');
  const mountedDb = path.join(tmp, 'mounted-hk', 'cyber-ledger.sqlite');
  const workRoot = path.join(tmp, 'work');

  const javaRepo = path.join(tmp, 'java-app');
  fs.cpSync(path.join(ROOT, 'examples', 'java-springboot-remittance'), javaRepo, {
    recursive: true,
    filter: (s) => !s.includes('.foss-remediator') && !s.includes('target')
  });

  // 2 apps sharing the same CorpParentBOM + CVE-2022-1471: one Tier-1 FPS app, one Tier-2 standard service
  await runDailyCyberOrgScan({
    apps: [
      {
        git_repo_url: 'https://git.bank.internal/hk/fps-tier1.git',
        application_id: 'hk-fps-tier1',
        region: 'HK',
        tier: 1,
        parentBoms: [{ packageKey: 'com.bank.hk.platform:hk-parent-bom', version: '2.4.0', ownership: 'CORPORATE' }]
      },
      {
        git_repo_url: 'https://git.bank.internal/hk/internal-tier2.git',
        application_id: 'hk-internal-tier2',
        region: 'HK',
        tier: 2,
        parentBoms: [{ packageKey: 'com.bank.hk.platform:hk-parent-bom', version: '2.4.0', ownership: 'CORPORATE' }]
      }
    ],
    repoMap: {
      'https://git.bank.internal/hk/fps-tier1.git': javaRepo,
      'https://git.bank.internal/hk/internal-tier2.git': javaRepo
    },
    dbPath: mountedDb,
    workRoot,
    snapshotDate: '2026-12-16',
    iqEvalMap: {
      'hk-fps-tier1': {
        reportId: 'iq-t1',
        components: [
          {
            packageUrl: 'pkg:maven/org.yaml/snakeyaml@1.33',
            componentIdentifier: { format: 'maven', coordinates: { groupId: 'org.yaml', artifactId: 'snakeyaml', version: '1.33' } },
            securityData: { securityIssues: [{ reference: 'CVE-2022-1471', severity: 9.8, cwe: 'CWE-502' }] }
          }
        ]
      },
      'hk-internal-tier2': {
        reportId: 'iq-t2',
        components: [
          {
            packageUrl: 'pkg:maven/org.yaml/snakeyaml@1.33',
            componentIdentifier: { format: 'maven', coordinates: { groupId: 'org.yaml', artifactId: 'snakeyaml', version: '1.33' } },
            securityData: { securityIssues: [{ reference: 'CVE-2022-1471', severity: 9.8, cwe: 'CWE-502' }] }
          }
        ]
      }
    },
    offline: true,
    baselineProbe: async () => ({ passed: true, exitCode: 0, output: 'ok' }),
    postBuildProbe: async () => ({ passed: true, exitCode: 0, output: 'ok' })
  });

  // Test all 3 Tier-2 queries via read-only MCP (`FOSS_MCP_ROLE=reader`) AND CLI!
  const mcpPath = path.join(ROOT, 'harness', 'mcp-server.mjs');
  const reqs = [
    JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05' } }),
    JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'foss_query', arguments: { action: 'canary-plan', dbPath: mountedDb } } }),
    JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'foss_query', arguments: { action: 'endpoint-exposure', dbPath: mountedDb, cveId: 'CVE-2022-1471' } } }),
    JSON.stringify({ jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'foss_query', arguments: { action: 'simulate-upgrade', dbPath: mountedDb, packageKey: 'com.bank.hk.platform:hk-parent-bom', targetVersion: '2.5.0' } } })
  ].join('\n') + '\n';

  const mcpOut = spawnSync(process.execPath, [mcpPath], {
    input: reqs,
    encoding: 'utf8',
    env: { ...process.env, FOSS_MCP_ROLE: 'reader' },
    timeout: 15000
  });
  assert.equal(mcpOut.status, 0, mcpOut.stderr);
  const resById = new Map(
    mcpOut.stdout
      .trim()
      .split(/\r?\n/)
      .map((l) => {
        const p = JSON.parse(l);
        return [p.id, p.result?.content?.[0]?.text ? JSON.parse(p.result.content[0].text) : p.result];
      })
  );

  // #6 Canary-First Cohort: MUST choose Tier-2 `hk-internal-tier2` as Canary BEFORE Tier-1 `hk-fps-tier1`!
  const canary = resById.get(2);
  assert.equal(canary.cohortCount, 1);
  assert.equal(canary.cohorts[0].canaryApp.applicationId, 'hk-internal-tier2');
  assert.equal(canary.cohorts[0].wave2Tier1ProtectedFollowers[0].applicationId, 'hk-fps-tier1');

  // #7 Endpoint Exposure: MUST return exposed HTTP endpoints for Tier-1 `hk-fps-tier1` without cloning repos!
  const ep = resById.get(3);
  assert.equal(ep.answerability, 'ANSWERABLE');
  assert.ok(ep.count >= 2);
  assert.equal(ep.exposures[0].applicationId, 'hk-fps-tier1', 'Tier-1 exposed endpoints must rank first');

  // #8 What-If Upgrade Simulator: MUST predict 2 apps (1 Tier-1 + 1 Tier-2), 2 CRITICAL CVEs cleared, and CANARY_FIRST_ROLLOUT!
  const sim = resById.get(4);
  assert.equal(sim.impactedAppCount, 2);
  assert.equal(sim.tierBreakdown.tier1, 1);
  assert.equal(sim.tierBreakdown.tier2, 1);
  assert.equal(sim.projectedCriticalCleared, 2);
  assert.ok(sim.recommendedStrategy.startsWith('CANARY_FIRST_ROLLOUT'));

  // Also smoke-verify CLI `query simulate-upgrade`
  const cliSim = JSON.parse(
    execFileSync(
      process.execPath,
      [path.join(ROOT, 'harness', 'cli.mjs'), 'query', 'simulate-upgrade', '--pkg', 'hk-parent-bom', '--to', '2.5.0', '--db-path', mountedDb],
      { encoding: 'utf8' }
    )
  );
  assert.equal(cliSim.impactedAppCount, 2);
});
