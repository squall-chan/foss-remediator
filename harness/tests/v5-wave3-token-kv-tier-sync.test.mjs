import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { detectAdapter } from '../lib/adapter-loader.mjs';
import {
  RECOVERY_ACTIONS,
  buildFailureReasoningPacket,
  runBestEffortBuildRecovery
} from '../lib/build-failure-recovery.mjs';
import {
  DYNAMIC_PIVOTS,
  buildPassFeedbackPacket,
  runDynamicRemediationLoop
} from '../lib/dynamic-remediation-loop.mjs';
import { renderExecutiveKpiMarkdown } from '../lib/executive-metrics.mjs';
import { buildGoldenDiffTriagePacket } from '../lib/golden-master.mjs';
import { buildTrackEBlueprintPacket } from '../lib/impact-analyzer.mjs';
import {
  MODEL_TIERS,
  estimateInvocationCostUsd,
  selectModelForTask
} from '../lib/inference-router.mjs';
import { openCyberLedger } from '../lib/ledger-store.mjs';
import { formatCoalescedWakePrompt } from '../lib/opencode-v1-wakeup.mjs';
import {
  buildCveAffinityCounts,
  compareReadyEntriesWithCveAffinity
} from '../lib/portfolio-scheduler.mjs';
import {
  SchedulerControlPlane,
  createSchedulerWatchdog
} from '../lib/scheduler-watchdog.mjs';
import { buildReachabilityTriagePacket } from '../lib/semantic-reachability.mjs';
import { initSession, registerCve, TRACKS } from '../lib/state-machine.mjs';
import {
  FOSS_TOOL_SCHEMAS,
  filterToolsForRole,
  isActionPermittedForRole
} from '../lib/tool-dispatcher.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..', '..');

function mkTmp(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function makeCrossGroupMavenRepo(dir) {
  fs.mkdirSync(path.join(dir, 'src', 'main', 'java', 'com', 'bank'), { recursive: true });
  fs.writeFileSync(
    path.join(dir, 'pom.xml'),
    `<project>
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.bank</groupId>
  <artifactId>wave3-feign-svc</artifactId>
  <version>1.0.0</version>
  <dependencies>
    <dependency>
      <groupId>org.springframework.cloud</groupId>
      <artifactId>spring-cloud-openfeign-core</artifactId>
      <version>4.1.4</version>
    </dependency>
    <dependency>
      <groupId>io.github.openfeign</groupId>
      <artifactId>feign-core</artifactId>
      <version>13.1.0</version>
    </dependency>
  </dependencies>
</project>
`,
    'utf8'
  );
  fs.writeFileSync(
    path.join(dir, 'src', 'main', 'java', 'com', 'bank', 'Client.java'),
    `package com.bank;
import feign.Feign;
public class Client {
  public String ping() { return Feign.class.getSimpleName(); }
}
`,
    'utf8'
  );
}

test('w3-1: MCP 2025 annotations, lean foss_agent_context, role action scoping, 24KB spill guard & minified CLI JSON', () => {
  // 1. Every tool schema has MCP 2025 annotations
  for (const tool of FOSS_TOOL_SCHEMAS) {
    assert.ok(tool.annotations && typeof tool.annotations === 'object', `${tool.name} missing MCP annotations`);
    assert.equal(typeof tool.annotations.readOnlyHint, 'boolean');
    assert.equal(typeof tool.annotations.destructiveHint, 'boolean');
    assert.equal(typeof tool.annotations.idempotentHint, 'boolean');
    assert.equal(typeof tool.annotations.openWorldHint, 'boolean');
  }

  // 2. Lean foss_agent_context is significantly smaller than full foss_query and hidden under thin-skill
  const agentCtx = FOSS_TOOL_SCHEMAS.find((t) => t.name === 'foss_agent_context');
  const fullQuery = FOSS_TOOL_SCHEMAS.find((t) => t.name === 'foss_query');
  assert.ok(agentCtx && fullQuery);
  assert.deepEqual(agentCtx.inputSchema.properties.action.enum, [
    'agent-context',
    'pass-history',
    'analysis-search',
    'method-exposure'
  ]);
  assert.ok(
    JSON.stringify(agentCtx).length < JSON.stringify(fullQuery).length * 0.45,
    'foss_agent_context schema must be <45% of full foss_query schema size'
  );
  const thinTools = filterToolsForRole(FOSS_TOOL_SCHEMAS, 'all', { exposure: 'thin-skill' });
  assert.equal(
    thinTools.some((t) => t.name === 'foss_agent_context'),
    false,
    'foss_agent_context must be stripped under thin-skill exposure'
  );

  // 3. Action-level role scoping blocks mutating actions for read-only architect & reviewer
  assert.equal(isActionPermittedForRole('architect', 'foss_state', 'status'), true);
  assert.equal(isActionPermittedForRole('architect', 'foss_state', 'transition'), false);
  assert.equal(isActionPermittedForRole('reviewer', 'foss_audit', 'ci-gate'), true);
  assert.equal(isActionPermittedForRole('reviewer', 'foss_audit', 'codemod'), false);

  const archTools = filterToolsForRole(FOSS_TOOL_SCHEMAS, 'architect');
  const archStateEnum = archTools.find((t) => t.name === 'foss_state')?.inputSchema?.properties?.action?.enum || [];
  assert.deepEqual(archStateEnum, ['status']);

  // 4. Live stdio MCP enforces role action fence AND spills payloads > FOSS_MCP_MAX_BYTES to .foss-remediator/tool-spill/
  const tmpRepo = mkTmp('foss-w3-mcp-');
  try {
    initSession(tmpRepo, { ecosystem: 'java-maven' });
    for (let i = 1; i <= 18; i++) {
      registerCve(tmpRepo, {
        cveId: `CVE-2022-4288${String(i).padStart(2, '0')}`,
        packageKey: `org.apache.commons:commons-text-${i}`,
        installedVersion: '1.9',
        targetVersion: '1.12.0',
        track: TRACKS.MINOR_OR_PATCH_UPGRADE
      });
    }
    const mcpPath = path.join(ROOT, 'harness', 'mcp-server.mjs');
    const reqs = [
      JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05' } }),
      JSON.stringify({
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/call',
        params: { name: 'foss_state', arguments: { action: 'transition', targetDir: tmpRepo, cveId: 'CVE-2022-428801', phase: 'REMEDIATED' } }
      }),
      JSON.stringify({
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: { name: 'foss_state', arguments: { action: 'status', targetDir: tmpRepo, compact: false } }
      })
    ].join('\n') + '\n';

    const res = spawnSync(process.execPath, [mcpPath], {
      input: reqs,
      encoding: 'utf8',
      env: { ...process.env, FOSS_WORKSPACE_DIR: tmpRepo, FOSS_MCP_ROLE: 'architect', FOSS_MCP_MAX_BYTES: '4096' },
      timeout: 15000
    });
    assert.equal(res.status, 0, `MCP failed: ${res.stderr}`);
    const lines = res.stdout.trim().split(/\r?\n/).map((l) => JSON.parse(l));
    assert.equal(lines.length, 3);
    assert.equal(lines[1].result.isError, true, 'Read-only architect must be blocked from mutating foss_state transition');
    assert.match(lines[1].result.content[0].text, /not permitted under FOSS_MCP_ROLE=architect/i);

    const spilled = JSON.parse(lines[2].result.content[0].text);
    assert.equal(spilled.spilledToDisk, true, 'Oversized MCP response must spill to disk');
    assert.ok(fs.existsSync(spilled.spillPath), 'Spill JSON file must exist on disk');
    assert.ok(spilled.originalBytes > 4096);

    // 5. CLI emits single-line minified JSON when non-TTY
    const cliRes = spawnSync(
      process.execPath,
      [path.join(ROOT, 'harness', 'cli.mjs'), 'status', '--target', tmpRepo],
      { encoding: 'utf8', timeout: 15000 }
    );
    assert.equal(cliRes.status, 0, `CLI failed: ${cliRes.stderr}`);
    const nonEmptyLines = cliRes.stdout.trim().split(/\r?\n/);
    assert.equal(nonEmptyLines.length, 1, 'Piped non-TTY CLI output must be single-line minified JSON');
    assert.doesNotThrow(() => JSON.parse(nonEmptyLines[0]));
  } finally {
    fs.rmSync(tmpRepo, { recursive: true, force: true });
  }
});

test('w3-2: Always-on prompt bloat trimmed, SKILL.md <= 4KB, GR-010v2/STOP-003 synced & agent frontmatter aligned', () => {
  const opencodeCfg = JSON.parse(fs.readFileSync(path.join(ROOT, 'opencode.json'), 'utf8'));
  assert.deepEqual(opencodeCfg.instructions, ['.opencode/OPENCODE_INSTRUCTIONS.md']);

  const instrPath = path.join(ROOT, '.opencode', 'OPENCODE_INSTRUCTIONS.md');
  assert.ok(fs.existsSync(instrPath));
  const instrBytes = fs.statSync(instrPath).size;
  assert.ok(instrBytes <= 1800, `OPENCODE_INSTRUCTIONS.md must be <= 1800B (got ${instrBytes}B)`);

  const skillPath = path.join(ROOT, 'packages', 'foss-remediator-skill', 'SKILL.md');
  const skillBytes = fs.statSync(skillPath).size;
  assert.ok(skillBytes <= 4000, `External SKILL.md must be <= 4000B (got ${skillBytes}B)`);
  const skillText = fs.readFileSync(skillPath, 'utf8');
  assert.match(skillText, /references\/cli-and-portfolio-guide\.md/);
  assert.ok(fs.existsSync(path.join(ROOT, 'packages', 'foss-remediator-skill', 'references', 'cli-and-portfolio-guide.md')));

  const hkmaRef = fs.readFileSync(
    path.join(ROOT, 'packages', 'foss-remediator-skill', 'references', 'hkma-governance-and-blast-radius.md'),
    'utf8'
  );
  assert.match(hkmaRef, /GR-010v2/);
  assert.match(hkmaRef, /STOP-003/);

  for (const agentFile of [
    'foss-remediation-architect.md',
    'foss-remediator.md',
    'foss-test-architect.md',
    'foss-review-summarizer.md'
  ]) {
    const raw = fs.readFileSync(path.join(ROOT, '.opencode', 'agents', agentFile), 'utf8');
    assert.match(raw, /^tools:\r?\n/m, `${agentFile} must declare tools: frontmatter`);
  }

  const ocCmd = fs.readFileSync(path.join(ROOT, '.opencode', 'commands', 'foss-review-brief.md'), 'utf8');
  const copCmd = fs.readFileSync(
    path.join(ROOT, 'packages', 'vscode-copilot-foss-remediator', '.github', 'prompts', 'foss-review-brief.prompt.md'),
    'utf8'
  );
  assert.match(ocCmd, /^agent:\s*foss-review-summarizer/m);
  assert.match(copCmd, /^agent:\s*foss-review-summarizer/m);
});

test('w3-3: 3-Zone Static-Prefix-First KV-cache alignment across all prompt builders + CVE-affinity queue batching', async () => {
  const tmpRepo = mkTmp('foss-w3-kv-');
  try {
    makeCrossGroupMavenRepo(tmpRepo);

    // 1. Build-failure recovery packet: identical static Zone-1 prefix across two different apps
    const bf1 = buildFailureReasoningPacket({
      repoDir: tmpRepo,
      appName: 'app-alpha',
      ecosystem: 'java-maven',
      buildError: 'NoSuchMethodError: feign.Client.execute'
    });
    const bf2 = buildFailureReasoningPacket({
      repoDir: tmpRepo,
      appName: 'app-beta',
      ecosystem: 'node-npm',
      buildError: 'Cannot find module lodash'
    });
    assert.ok(bf1.compactPromptDigest.startsWith('[BUILD-FAILURE RECOVERY PACKET — STATIC PREFIX]'));
    assert.equal(
      bf1.compactPromptDigest.split('--- SHARED ARCHETYPE')[0],
      bf2.compactPromptDigest.split('--- SHARED ARCHETYPE')[0],
      'Zone 1 static prefix must be byte-identical across different apps'
    );

    // 2. Dynamic OODA pass packet: identical static Zone-1 prefix across Pass #1 and Pass #2
    const p1 = buildPassFeedbackPacket({
      repoDir: tmpRepo,
      appName: 'app-alpha',
      ecosystem: 'java-maven',
      passNumber: 1,
      buildError: 'NoSuchMethodError: foo'
    });
    const p2 = buildPassFeedbackPacket({
      repoDir: tmpRepo,
      appName: 'app-beta',
      ecosystem: 'python-pip',
      passNumber: 2,
      buildError: 'ImportError: bar'
    });
    assert.ok(p1.compactPromptDigest.startsWith('[RUNTIME OODA DYNAMIC PIVOT — STATIC PREFIX]'));
    assert.equal(
      p1.compactPromptDigest.split('--- SHARED CVE')[0],
      p2.compactPromptDigest.split('--- SHARED CVE')[0]
    );

    // 3. Semantic reachability, Track E blueprint, Golden Master diff triage, Wake-up prompt
    const sr1 = buildReachabilityTriagePacket({
      repoDir: tmpRepo,
      ecosystem: 'java-maven',
      finding: { cveId: 'CVE-2022-1471', packageKey: 'org.yaml:snakeyaml', installedVersion: '1.33' },
      reachability: { status: 'POTENTIALLY_REACHABLE' }
    });
    const sr2 = buildReachabilityTriagePacket({
      repoDir: tmpRepo,
      ecosystem: 'node-npm',
      finding: { cveId: 'CVE-2024-9999', packageKey: 'lodash', installedVersion: '4.17.20' },
      reachability: { status: 'REACHABLE' }
    });
    assert.ok(sr1.compactPromptDigest.startsWith('[LAYER 3.5 SEMANTIC REACHABILITY TRIAGE — STATIC PREFIX]'));
    assert.equal(
      sr1.compactPromptDigest.split('--- SHARED CVE')[0],
      sr2.compactPromptDigest.split('--- SHARED CVE')[0]
    );

    const te1 = buildTrackEBlueprintPacket({
      repoDir: tmpRepo,
      ecosystem: 'java-maven',
      finding: { cveId: 'CVE-2020-1111', packageKey: 'old:lib', installedVersion: '1.0' }
    });
    assert.ok(te1.compactPromptDigest.startsWith('[TRACK E REPLACEMENT BLUEPRINT PACKET — STATIC PREFIX]'));

    const gm1 = buildGoldenDiffTriagePacket({
      cveId: 'CVE-2022-1471',
      packageKey: 'org.yaml:snakeyaml',
      installedVersion: '1.33',
      targetVersion: '2.2',
      diffResult: { matched: false, diffs: [{ path: '$.message', expected: 'old', actual: 'new' }] }
    });
    assert.ok(gm1.compactPromptDigest.startsWith('[GOLDEN-MASTER SEMANTIC DIFF TRIAGE — STATIC PREFIX]'));

    const wk1 = formatCoalescedWakePrompt([{ priority: 'HIGH', eventType: 'DLQ', summary: 'One' }]);
    const wk2 = formatCoalescedWakePrompt([
      { priority: 'NORMAL', eventType: 'DONE', summary: 'Two' },
      { priority: 'NORMAL', eventType: 'DONE', summary: 'Three' }
    ]);
    assert.ok(wk1.startsWith('[FOSS-REMEDIATOR AUTOMATIC WAKE-UP — STATIC PREFIX]'));
    assert.equal(wk1.split('--- VOLATILE WAKE BATCH ---')[0], wk2.split('--- VOLATILE WAKE BATCH ---')[0]);

    // 4. Watchdog anomaly packet keeps volatile tick in Zone 3
    let nowMs = 1_000_000;
    const cp = new SchedulerControlPlane({ nowFn: () => nowMs });
    let capturedAnomaly = null;
    const wd = createSchedulerWatchdog({
      controlPlane: cp,
      controller: { currentLimit: 4, maxConcurrency: 8, setExternalLimit: () => {} },
      getSchedulerMetrics: () => ({ activeCount: 1, readyCount: 3, waitingDagCount: 0, readyByEcosystem: { 'java-maven': 3 } }),
      nowFn: () => nowMs,
      stallThresholdMs: 5000,
      supervisorCallback: async (pkt) => {
        capturedAnomaly = pkt;
        return { directives: [] };
      }
    });
    nowMs += 60000;
    await wd.evaluateTick();
    wd.stop();
    assert.ok(capturedAnomaly?.compactPromptDigest?.startsWith('[SCHEDULER WATCHDOG ANOMALY — STATIC PREFIX]'));
    assert.ok(!capturedAnomaly.compactPromptDigest.split('\n')[0].includes('tick='));

    // 5. CVE-Affinity secondary sort clusters sibling apps sharing CVE-2022-1471 consecutively
    const entries = [
      { planNode: { appName: 'svc-a', criticalPathDepth: 0, graphPriorityScore: 10, downstreamCount: 0, heftRankMs: 0 }, job: { cves: [{ cveId: 'CVE-2024-0001' }] } },
      { planNode: { appName: 'svc-b', criticalPathDepth: 0, graphPriorityScore: 10, downstreamCount: 0, heftRankMs: 0 }, job: { cves: [{ cveId: 'CVE-2022-1471' }] } },
      { planNode: { appName: 'svc-c', criticalPathDepth: 0, graphPriorityScore: 10, downstreamCount: 0, heftRankMs: 0 }, job: { cves: [{ cveId: 'CVE-2024-0002' }] } },
      { planNode: { appName: 'svc-d', criticalPathDepth: 0, graphPriorityScore: 10, downstreamCount: 0, heftRankMs: 0 }, job: { cves: [{ cveId: 'CVE-2022-1471' }] } },
      { planNode: { appName: 'svc-bom', criticalPathDepth: 2, graphPriorityScore: 10, downstreamCount: 1, heftRankMs: 0 }, job: { cves: [{ cveId: 'CVE-2024-0003' }] } }
    ];
    const counts = buildCveAffinityCounts(entries);
    entries.sort((a, b) => compareReadyEntriesWithCveAffinity(a, b, counts));
    assert.equal(entries[0].planNode.appName, 'svc-bom', 'Higher criticalPathDepth must still go first');
    assert.deepEqual(
      [entries[1].planNode.appName, entries[2].planNode.appName],
      ['svc-b', 'svc-d'],
      'Sibling apps sharing CVE-2022-1471 must be batched consecutively for Zone-2 KV-cache hits'
    );
  } finally {
    fs.rmSync(tmpRepo, { recursive: true, force: true });
  }
});

test('w3-4: Multi-Tier Model Cascade router (Tier 1/2/3), Escalate-on-Failure & KV-cache cost discount', () => {
  const env = {
    FOSS_LLM_TIER1_MODEL: 'custom-haiku',
    FOSS_LLM_TIER2_MODEL: 'custom-sonnet',
    FOSS_LLM_TIER3_MODEL: 'custom-opus'
  };

  const t1 = selectModelForTask({ component: 'golden_diff_triage', passNumber: 1, env });
  assert.equal(t1.tier, MODEL_TIERS.TIER_1_FAST);
  assert.equal(t1.model, 'custom-haiku');
  assert.equal(t1.escalated, false);

  const t1Esc = selectModelForTask({ component: 'golden_diff_triage', passNumber: 2, env });
  assert.equal(t1Esc.tier, MODEL_TIERS.TIER_2_MID);
  assert.equal(t1Esc.model, 'custom-sonnet');
  assert.equal(t1Esc.escalated, true);

  const t2 = selectModelForTask({ component: 'ooda_pivot', passNumber: 1, env });
  assert.equal(t2.tier, MODEL_TIERS.TIER_2_MID);
  assert.equal(t2.model, 'custom-sonnet');

  const t2Esc = selectModelForTask({ component: 'ooda_pivot', passNumber: 2, env });
  assert.equal(t2Esc.tier, MODEL_TIERS.TIER_3_FRONTIER);
  assert.equal(t2Esc.model, 'custom-opus');
  assert.equal(t2Esc.escalated, true);

  const t3Bom = selectModelForTask({ component: 'build_recovery', passNumber: 1, isNovelBomConflict: true, env });
  assert.equal(t3Bom.tier, MODEL_TIERS.TIER_3_FRONTIER);
  assert.equal(t3Bom.escalationReason, 'NOVEL_PARENT_BOM_CONFLICT');

  const t3Wd = selectModelForTask({ component: 'watchdog_tier2', env });
  assert.equal(t3Wd.tier, MODEL_TIERS.TIER_3_FRONTIER);

  const cost = estimateInvocationCostUsd({
    tier: MODEL_TIERS.TIER_2_MID,
    promptTokens: 10000,
    cachedTokens: 8000,
    completionTokens: 1000
  });
  assert.ok(cost.cacheSavingsUsd > 0, '80% KV-cache hits must generate measurable USD savings');
  assert.ok(cost.totalCostUsd < (10000 * 3 + 1000 * 15) / 1_000_000);
});

test('w3-5: 1-Call rankedHypotheses [H1, H2, H3] & SQLite negative_repair_memory in Build Recovery and OODA Loop', async () => {
  const dataDir = mkTmp('foss-w3-ledger-');
  const dataDir2 = mkTmp('foss-w3-ledger2-');
  const repo1 = mkTmp('foss-w3-rec1-');
  const repo2 = mkTmp('foss-w3-ooda-');
  const ledger = openCyberLedger(dataDir);
  const ledger2 = openCyberLedger(dataDir2);
  try {
    makeCrossGroupMavenRepo(repo1);
    makeCrossGroupMavenRepo(repo2);

    const det1 = await detectAdapter(repo1);
    const det2 = await detectAdapter(repo2);

    const queryNexusFn = async ({ packageKey }) => {
      if (packageKey === 'io.github.openfeign:feign-core') {
        return { queried: true, availableVersions: ['13.1.0', '13.2.0', '13.3.1'], quarantinedVersions: [] };
      }
      return { queried: true, availableVersions: ['4.1.0', '4.1.4'], quarantinedVersions: [] };
    };
    const skewError =
      'java.lang.NoSuchMethodError: feign.RequestTemplate.resolve() — cross-group mismatch between org.springframework.cloud:spring-cloud-openfeign-core:4.1.4 and io.github.openfeign:feign-core:13.1.0';

    // 1. Build-Failure Recovery: 1 LLM call returns [H1 (fails build), H2 (passes build)]
    let recoveryReasonerCalls = 0;
    const rec = await runBestEffortBuildRecovery({
      repoDir: repo1,
      appName: 'wave3-feign-svc',
      ecosystem: 'java-maven',
      adapter: det1.adapter,
      ledger,
      appliedCves: [
        {
          cveId: 'CVE-2024-8888',
          packageKey: 'org.springframework.cloud:spring-cloud-openfeign-core',
          installedVersion: '4.1.0',
          targetVersion: '4.1.4',
          patched: true,
          minSameMajorFixFloor: '4.1.2'
        }
      ],
      initialBuildResult: {
        passed: false,
        error: skewError
      },
      queryNexusFn,
      buildProbe: async () => {
        const pom = fs.readFileSync(path.join(repo1, 'pom.xml'), 'utf8');
        if (/<artifactId>feign-core<\/artifactId>\s*<version>13\.3\.1<\/version>/.test(pom)) {
          return { passed: true, output: 'BUILD SUCCESS' };
        }
        return { passed: false, error: skewError };
      },
      reasonerCallback: async (_packet, meta) => {
        recoveryReasonerCalls += 1;
        assert.equal(meta.modelRouting.tier, MODEL_TIERS.TIER_2_MID);
        return {
          rankedHypotheses: [
            {
              action: RECOVERY_ACTIONS.ALIGN_COMPANION_OR_TRANSITIVE_MINOR,
              changes: [{ packageKey: 'io.github.openfeign:feign-core', targetVersion: '13.2.0' }],
              rationale: 'Try intermediate minor 13.2.0 first'
            },
            {
              action: RECOVERY_ACTIONS.ALIGN_COMPANION_OR_TRANSITIVE_MINOR,
              changes: [{ packageKey: 'io.github.openfeign:feign-core', targetVersion: '13.3.1' }],
              rationale: 'Align feign-core to 13.3.1 matching OpenFeign 4.1.4'
            }
          ]
        };
      }
    });
    assert.equal(rec.recovered, true);
    assert.equal(recoveryReasonerCalls, 1, 'H1 fail -> H2 pass must complete in 1 LLM call');
    assert.equal(rec.llmCallsUsed, 1);
    assert.equal(rec.hypothesesEvaluated, 2);

    // Failed H1 (13.2.0) MUST be persisted to SQLite negative_repair_memory & injected into future packets!
    const negRows = ledger.listNegativeRepairMemory({ ecosystem: 'java-maven', packageKey: 'io.github.openfeign:feign-core' });
    assert.ok(negRows.some((r) => r.attemptedVersion === '13.2.0' && r.outcomeType === 'BUILD_FAILED'));
    const nextPkt = buildFailureReasoningPacket({
      repoDir: repo1,
      appName: 'wave3-feign-svc',
      ecosystem: 'java-maven',
      buildError: 'NoSuchMethodError: feign-core',
      negativeRepairMemory: negRows
    });
    assert.match(nextPkt.compactPromptDigest, /Negative Repair Memory \(DO NOT RETRY\)/);
    assert.match(nextPkt.compactPromptDigest, /13\.2\.0/);

    // 2. Dynamic OODA Loop: 1 LLM call returns [H1 (Policy Fence rejects hallucinated 99.9.9), H2 (valid 13.3.1 passes)]
    let oodaCalls = 0;
    const ooda = await runDynamicRemediationLoop({
      repoDir: repo2,
      appName: 'wave3-ooda-svc',
      applicationId: 'wave3-ooda-svc',
      ecosystem: 'java-maven',
      adapter: det2.adapter,
      ledger: ledger2,
      enableDeterministicFastPath: false,
      activeCves: [
        {
          cveId: 'CVE-2024-8888',
          packageKey: 'org.springframework.cloud:spring-cloud-openfeign-core',
          installedVersion: '4.1.0',
          targetVersion: '4.1.4'
        }
      ],
      initialBuildResult: {
        passed: false,
        exitCode: 1,
        error: skewError
      },
      nexusVersionMap: {
        'io.github.openfeign:feign-core': ['13.1.0', '13.2.0', '13.3.1'],
        'org.springframework.cloud:spring-cloud-openfeign-core': ['4.1.4']
      },
      buildProbe: async () => {
        const pom = fs.readFileSync(path.join(repo2, 'pom.xml'), 'utf8');
        if (/<artifactId>feign-core<\/artifactId>\s*<version>13\.3\.1<\/version>/.test(pom)) {
          return { passed: true, exitCode: 0, output: 'BUILD SUCCESS' };
        }
        return { passed: false, exitCode: 1, error: skewError };
      },
      architectCallback: async (_pkt, meta) => {
        oodaCalls += 1;
        assert.equal(meta.modelRouting.tier, MODEL_TIERS.TIER_2_MID);
        return {
          rankedHypotheses: [
            {
              pivot: DYNAMIC_PIVOTS.PIVOT_COMPANION_ALIGNMENT,
              changes: [{ packageKey: 'io.github.openfeign:feign-core', targetVersion: '99.9.9' }],
              rationale: 'Hallucinated version (Policy Fence must reject)'
            },
            {
              pivot: DYNAMIC_PIVOTS.PIVOT_COMPANION_ALIGNMENT,
              changes: [{ packageKey: 'io.github.openfeign:feign-core', targetVersion: '13.3.1' }],
              rationale: 'Verified non-quarantined 13.3.1 alignment'
            }
          ]
        };
      }
    });
    assert.equal(ooda.recovered, true);
    assert.equal(oodaCalls, 1, 'Policy-fence reject on H1 -> H2 pass must complete in 1 LLM call');
    assert.equal(ooda.llmCallsUsed, 1);
    const oodaNeg = ledger2.listNegativeRepairMemory({ ecosystem: 'java-maven', packageKey: 'io.github.openfeign:feign-core' });
    assert.ok(oodaNeg.some((r) => r.attemptedVersion === '99.9.9' && r.outcomeType === 'POLICY_FENCE_REJECTED'));
  } finally {
    ledger.close();
    ledger2.close();
    fs.rmSync(dataDir, { recursive: true, force: true });
    fs.rmSync(dataDir2, { recursive: true, force: true });
    fs.rmSync(repo1, { recursive: true, force: true });
    fs.rmSync(repo2, { recursive: true, force: true });
  }
});

test('w3-6: SQLite llm_invocations ROI telemetry + Copilot private:true & 5 synced agents + IP-safe install-to-target', () => {
  // 1. SQLite llm_invocations + v_llm_roi_by_component + executive KPI report
  const dataDir = mkTmp('foss-w3-roi-');
  const tmpTarget = mkTmp('foss-w3-target-');
  const ledger = openCyberLedger(dataDir);
  try {
    const snapDate = '2026-12-18';
    ledger.upsertAppResult({
      snapshotDate: snapDate,
      runId: 'w3-roi-run',
      app: {
        applicationId: 'app-roi-1',
        appName: 'app-roi-1',
        gitRepoUrl: 'https://github.com/hkbank/app-roi-1.git',
        ecosystem: 'java-maven',
        buildVerified: true,
        buildStatus: 'BUILD_PASSED',
        findings: [
          {
            cveId: 'CVE-2022-1471',
            packageKey: 'org.yaml:snakeyaml',
            installedVersion: '1.33',
            targetVersion: '2.2',
            severity: 'CRITICAL',
            track: 'MAJOR_UPGRADE_DEEP_DIVE',
            status: 'PATCHED',
            cleared: true,
            prReady: true
          }
        ]
      }
    });

    ledger.recordLlmInvocation({
      snapshotDate: snapDate,
      applicationId: 'app-roi-1',
      cveId: 'CVE-2022-1471',
      component: 'test_synthesis',
      modelTier: MODEL_TIERS.TIER_2_MID,
      modelName: 'tier2-balanced',
      promptTokens: 6000,
      cachedTokens: 4500,
      completionTokens: 1200,
      latencyMs: 1400,
      succeeded: true
    });
    ledger.recordLlmInvocation({
      snapshotDate: snapDate,
      applicationId: 'app-roi-1',
      cveId: 'CVE-2022-1471',
      component: 'review_summarizer',
      modelTier: MODEL_TIERS.TIER_1_FAST,
      modelName: 'tier1-fast',
      promptTokens: 3000,
      cachedTokens: 2400,
      completionTokens: 400,
      latencyMs: 600,
      succeeded: true
    });

    const roi = ledger.queryLlmRoiByComponent({ snapshotDate: snapDate });
    assert.equal(roi.length, 2);
    const tsRow = roi.find((r) => r.component === 'test_synthesis');
    assert.equal(tsRow.kvCacheHitPct, 75);
    assert.equal(tsRow.successRatePct, 100);
    assert.ok(tsRow.totalCacheSavingsUsd > 0);

    const kpis = ledger.queryExecutiveKpis({ snapshotDate: snapDate });
    assert.equal(kpis.llmRoiByComponent.length, 2);
    assert.equal(kpis.harnessPerformance.llmTokensPrompt, 9000);
    assert.equal(kpis.harnessPerformance.llmTokensCached, 6900);
    assert.ok(kpis.harnessPerformance.kvCacheHitPct > 70);
    assert.ok(kpis.harnessPerformance.estimatedCacheSavingsUsd > 0);

    const md = renderExecutiveKpiMarkdown(kpis);
    assert.match(md, /## 5\. LLM Component ROI & KV-Cache Telemetry/);
    assert.match(md, /test_synthesis/);

    // 2. VS Code Copilot package is strictly private:true and has all 5 synced agents
    const copilotPkg = JSON.parse(
      fs.readFileSync(path.join(ROOT, 'packages', 'vscode-copilot-foss-remediator', 'package.json'), 'utf8')
    );
    assert.equal(copilotPkg.private, true);
    assert.equal(copilotPkg.license, 'UNLICENSED');
    for (const agent of [
      'foss-orchestrator.agent.md',
      'foss-review-summarizer.agent.md',
      'foss-remediation-architect.agent.md',
      'foss-test-architect.agent.md',
      'foss-remediator.agent.md'
    ]) {
      assert.ok(
        fs.existsSync(path.join(ROOT, 'packages', 'vscode-copilot-foss-remediator', '.github', 'agents', agent)),
        `Missing synced Copilot agent: ${agent}`
      );
    }

    // 3. install-to-target.mjs NEVER copies proprietary harness/core/intelligence into target repos
    const inst = spawnSync(
      process.execPath,
      [path.join(ROOT, 'scripts', 'install-to-target.mjs'), tmpTarget],
      { encoding: 'utf8', timeout: 15000 }
    );
    assert.equal(inst.status, 0, `install-to-target failed: ${inst.stderr}`);
    assert.ok(fs.existsSync(path.join(tmpTarget, 'opencode.json')));
    assert.ok(fs.existsSync(path.join(tmpTarget, '.opencode', 'OPENCODE_INSTRUCTIONS.md')));
    assert.equal(
      fs.existsSync(path.join(tmpTarget, 'harness')),
      false,
      'install-to-target.mjs MUST NOT copy proprietary harness/ into target repos'
    );
    assert.equal(
      fs.existsSync(path.join(tmpTarget, 'harness', 'core', 'intelligence')),
      false,
      'install-to-target.mjs MUST NOT copy harness/core/intelligence/ into target repos'
    );
  } finally {
    ledger.close();
    fs.rmSync(dataDir, { recursive: true, force: true });
    fs.rmSync(tmpTarget, { recursive: true, force: true });
  }
});
