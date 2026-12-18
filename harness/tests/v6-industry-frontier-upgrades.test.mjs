import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';

import { buildSanitizedSubprocessEnv, spawnAsync } from '../lib/exec-async.mjs';
import { verify as verifyNodeNpm } from '../../adapters/node-npm/adapter.mjs';
import { buildNexusMinorCandidateLadder, reconcileFixWithNexus } from '../lib/nexus-registry.mjs';
import { classifyAndQuarantineFlakyFailures, runFastLocalSyntaxPrecheck } from '../lib/flaky-test-quarantine.mjs';
import { DYNAMIC_PIVOTS, runDynamicRemediationLoop } from '../lib/dynamic-remediation-loop.mjs';
import {
  diffPublicApiSignatures,
  intersectAbiDiffWithCodeGraph,
  parseDtsApiSignatures,
  parseJavapPublicOutput,
  parseNativeAbiToolOutput,
  parsePythonApiSignatures
} from '../lib/abi-diff-analyzer.mjs';
import { evaluateCisaSsvcDecision, prioritizePortfolioWithSsvc } from '../lib/ssvc-prioritizer.mjs';
import {
  buildCycloneDx16WithCdxaAndVex,
  emitInTotoDsseAttestation,
  generateEphemeralEd25519KeyPair,
  verifyDsseAttestation
} from '../lib/attestation-emitter.mjs';
import { openCyberLedger } from '../lib/ledger-store.mjs';
import {
  FOSS_TOOL_SCHEMAS,
  buildTrackEElicitationRequest,
  getDeferredMcpTools,
  parseTrackEElicitationResponse,
  searchDeferredFossTools
} from '../lib/tool-dispatcher.mjs';
import { importScipJsonToCodeGraph, parseScipSymbolDescriptor, queryCodeGraphBySymbol } from '../lib/code-graph-sqlite.mjs';
import { ingestRuntimeTrace, parseJfrAndEbpfRuntimeTrace } from '../lib/native-reachability.mjs';
import { exportDistilledRuleAsOpenRewriteYaml } from '../lib/codemod-distiller.mjs';
import { generateTrackEVirtualPatchShims } from '../lib/impact-analyzer.mjs';
import { buildJitCatchingTestPacket } from '../lib/test-generator.mjs';
import { runOfflineModelEvalSuite } from '../../evals/foss-eval-runner.mjs';

function makeTmpDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('v6-1: P0 Supply-Chain Security — subprocess env sanitization, npm --ignore-scripts default, and 72h cooldown + KEV bypass', async () => {
  // 1a. Subprocess env sanitizer strips sensitive control-plane/LLM/cloud secrets by default
  const dirtyEnv = {
    PATH: process.env.PATH || '',
    JAVA_HOME: '/opt/jdk21',
    SONATYPE_IQ_PASSWORD: 'super-secret-iq-pass',
    GITHUB_TOKEN: 'ghp_secret123',
    OPENAI_API_KEY: 'sk-secret-llm',
    AWS_SECRET_ACCESS_KEY: 'aws-secret',
    CONFLUENCE_API_TOKEN: 'conf-secret',
    NPM_TOKEN: 'npm_secret'
  };
  const cleanEnv = buildSanitizedSubprocessEnv(dirtyEnv);
  assert.equal(cleanEnv.JAVA_HOME, '/opt/jdk21');
  assert.equal(cleanEnv.SONATYPE_IQ_PASSWORD, undefined);
  assert.equal(cleanEnv.GITHUB_TOKEN, undefined);
  assert.equal(cleanEnv.OPENAI_API_KEY, undefined);
  assert.equal(cleanEnv.AWS_SECRET_ACCESS_KEY, undefined);
  assert.equal(cleanEnv.CONFLUENCE_API_TOKEN, undefined);
  assert.equal(cleanEnv.NPM_TOKEN, undefined);

  // Scoped allowEnvKeys preserves ONLY explicitly whitelisted secret
  const iqScopedEnv = buildSanitizedSubprocessEnv(dirtyEnv, { allowEnvKeys: ['SONATYPE_IQ_PASSWORD'] });
  assert.equal(iqScopedEnv.SONATYPE_IQ_PASSWORD, 'super-secret-iq-pass');
  assert.equal(iqScopedEnv.GITHUB_TOKEN, undefined);
  assert.equal(iqScopedEnv.OPENAI_API_KEY, undefined);

  // Real subprocess verification via spawnAsync
  const childRes = await spawnAsync(
    process.execPath,
    ['-e', 'process.stdout.write(JSON.stringify({ gh: process.env.GITHUB_TOKEN || null, iq: process.env.SONATYPE_IQ_PASSWORD || null }))'],
    { env: dirtyEnv, allowEnvKeys: ['SONATYPE_IQ_PASSWORD'] }
  );
  assert.equal(childRes.status, 0);
  const childSeen = JSON.parse(childRes.stdout);
  assert.equal(childSeen.gh, null);
  assert.equal(childSeen.iq, 'super-secret-iq-pass');

  // 1b. Node/npm adapter enforces --ignore-scripts by default on lockfile sync
  const tmpNpm = makeTmpDir('foss-v6-npm-');
  try {
    fs.writeFileSync(
      path.join(tmpNpm, 'package.json'),
      JSON.stringify({ name: 'demo', version: '1.0.0', scripts: { test: 'node -e "process.exit(0)"' }, dependencies: { axios: '1.7.4' } }, null, 2),
      'utf8'
    );
    const capturedCalls = [];
    const verifyRes = await verifyNodeNpm(tmpNpm, {
      syncLockfile: true,
      verifyExploits: false,
      runNpmImpl: async (_dir, args, opts) => {
        capturedCalls.push({ args, phase: opts.phase });
        return { exitCode: 0, digest: { logPath: null }, compactText: 'ok' };
      }
    });
    assert.equal(verifyRes.testsPassed, true);
    assert.equal(verifyRes.scriptsSuppressed, true);
    const syncCall = capturedCalls.find((c) => c.phase === 'verify-sync');
    assert.ok(syncCall, 'syncLockfile must invoke verify-sync');
    assert.ok(syncCall.args.includes('--ignore-scripts'), 'npm install must pass --ignore-scripts by default');
  } finally {
    fs.rmSync(tmpNpm, { recursive: true, force: true });
  }

  // 1c. Nexus 72h release-age cooldown is enabled by default, with automatic CISA KEV emergency bypass
  const refDate = new Date('2026-12-19T12:00:00Z');
  const nexusInfo = {
    queried: true,
    availableVersions: ['1.6.0', '1.6.5', '1.6.9'],
    quarantinedVersions: [],
    versionTimestamps: {
      '1.6.5': '2026-12-10T00:00:00Z', // 9 days old (safe)
      '1.6.9': '2026-12-19T08:00:00Z'  // 4 hours old (immature -> quarantined by 72h cooldown!)
    }
  };
  const normalLadder = buildNexusMinorCandidateLadder({
    packageKey: 'axios',
    installedVersion: '1.6.0',
    nexusInfo,
    referenceDate: refDate
  });
  assert.ok(normalLadder.versions.includes('1.6.5'));
  assert.ok(!normalLadder.versions.includes('1.6.9'), '4-hour-old package must be blocked by default 72h cooldown');
  assert.ok(normalLadder.rejected.some((r) => r.version === '1.6.9' && r.reason.includes('cooldown')));

  const kevRec = reconcileFixWithNexus({
    packageKey: 'axios',
    installedVersion: '1.6.0',
    reliableFixedVersions: ['1.6.9'],
    nexusInfo,
    isKev: true,
    referenceDate: refDate
  });
  assert.equal(kevRec.selectedVersion, '1.6.9', 'CISA KEV emergency bypass must allow immediate patch');
  assert.equal(kevRec.status, 'MATCHED_RELIABLE_AND_NEXUS');
});

test('v6-2: Flaky-Test Quarantine (fail-closed) + Fast Syntax Precheck + Stripe Minions CI Cap', async () => {
  const tmpDir = makeTmpDir('foss-v6-flaky-');
  try {
    // 2a. Fast local syntax precheck catches broken JSON/Java immediately (< 50ms)
    fs.writeFileSync(path.join(tmpDir, 'Broken.java'), 'public class Broken { void run() { if (true) { }\n', 'utf8');
    fs.writeFileSync(path.join(tmpDir, 'Valid.java'), 'public class Valid { void run() { if (true) {} } }\n', 'utf8');
    const preBad = runFastLocalSyntaxPrecheck({ repoDir: tmpDir, changedFiles: ['Broken.java', 'Valid.java'] });
    assert.equal(preBad.passed, false);
    assert.equal(preBad.errors.length, 1);
    assert.equal(preBad.errors[0].file, 'Broken.java');

    const preGood = runFastLocalSyntaxPrecheck({ repoDir: tmpDir, changedFiles: ['Valid.java'] });
    assert.equal(preGood.passed, true);

    // 2b. Flaky test quarantine refuses to quarantine affected/CVE tests, quarantines unrelated transient flakes into SQLite
    const ledger = openCyberLedger(path.join(tmpDir, 'ledger'));
    try {
      let rerunCounter = 0;
      const qRes = await classifyAndQuarantineFlakyFailures({
        failingTests: [
          'com.bank.PaymentControllerCve2024Test#exploitBlocked',
          'com.bank.UnrelatedTelemetryFlakeTest#timeoutSpike'
        ],
        codeGraphAffectedFiles: ['src/main/PaymentController.java'],
        repoSlug: 'bank/payments-api',
        applicationId: 'payments-api',
        ledger,
        rerunSingleTestFn: async (testName) => {
          rerunCounter++;
          return { passed: testName.includes('UnrelatedTelemetryFlakeTest') };
        }
      });
      assert.equal(qRes.allFailuresWereFlakes, false, 'CVE/exploit test must NEVER be quarantined');
      assert.equal(qRes.realRegressions.length, 1);
      assert.equal(qRes.quarantinedFlakes.length, 1);
      assert.equal(rerunCounter, 1, 'Security/CVE test must not even be eligible for flaky quarantine');

      const storedFlakes = ledger.listFlakyTests({ repoSlug: 'bank/payments-api' });
      assert.equal(storedFlakes.length, 1);
      assert.equal(storedFlakes[0].testName, 'com.bank.UnrelatedTelemetryFlakeTest#timeoutSpike');
    } finally {
      ledger.close();
    }

    // 2c. Dynamic remediation loop short-circuits on fast syntax precheck BEFORE calling expensive buildProbe
    fs.mkdirSync(path.join(tmpDir, 'src'), { recursive: true });
    fs.writeFileSync(path.join(tmpDir, 'src', 'App.java'), 'public class App { void ok() {} }\n', 'utf8');
    let buildProbeCalls = 0;
    let archCalls = 0;
    const loopRes = await runDynamicRemediationLoop({
      repoDir: tmpDir,
      appName: 'demo-app',
      ecosystem: 'java-maven',
      activeCves: [{ cveId: 'CVE-2026-1001', packageKey: 'org.yaml:snakeyaml', installedVersion: '1.33', targetVersion: '2.2' }],
      initialBuildResult: { passed: false, exitCode: 1, output: 'cannot find symbol: Yaml()' },
      maxPasses: 3,
      maxFullBuildRounds: 1,
      enableFastSyntaxPrecheck: true,
      architectCallback: async () => {
        archCalls++;
        if (archCalls === 1) {
          return {
            pivot: DYNAMIC_PIVOTS.PIVOT_CODEMOD_OR_ADAPTER,
            rationale: 'Inject broken syntax to verify <5s precheck short-circuit',
            fileEdits: [{ path: 'src/App.java', target: 'void ok() {}', replacement: 'void broken() { if (true) { }' }]
          };
        }
        return { pivot: DYNAMIC_PIVOTS.TERMINATE_PARTIAL_OR_ESCALATE, rationale: 'Done testing precheck' };
      },
      buildProbe: async () => {
        buildProbeCalls++;
        return { passed: false, exitCode: 1, output: 'Compilation failure' };
      }
    });
    assert.equal(loopRes.recovered, false);
    assert.equal(buildProbeCalls, 0, 'Fast syntax precheck must short-circuit BEFORE invoking slow Maven/Gradle buildProbe');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('v6-3: 0-Token ABI/Bytecode Compatibility Differ intersected with Code-Graph call sites (Java, TS, Python, Go/Rust)', () => {
  // Java javap diff
  const oldJava = parseJavapPublicOutput(`
public class org.yaml.snakeyaml.Yaml {
  public org.yaml.snakeyaml.Yaml();
  public java.lang.Object load(java.lang.String);
  public void removedLegacyHook(java.lang.String);
}
`);
  const newJava = parseJavapPublicOutput(`
public class org.yaml.snakeyaml.Yaml {
  public org.yaml.snakeyaml.Yaml(org.yaml.snakeyaml.LoaderOptions);
  public java.lang.Object load(java.lang.String);
}
`);
  const javaDiff = diffPublicApiSignatures(oldJava, newJava);
  assert.ok(javaDiff.breakingChanges.length >= 1);

  // Unimpacted call site -> zeroBreakingImpactProven = true
  const safeImpact = intersectAbiDiffWithCodeGraph(javaDiff, [
    { file: 'src/ConfigLoader.java', line: 18, libraryClass: 'org.yaml.snakeyaml.Yaml', libraryMethod: 'load' }
  ]);
  assert.equal(safeImpact.zeroBreakingImpactProven, true);
  assert.equal(safeImpact.preemptiveTrackDEscalation, false);
  assert.ok(safeImpact.unimpactedBreaksCount >= 1);

  // Impacted call site -> preemptiveTrackDEscalation = true
  const brokenImpact = intersectAbiDiffWithCodeGraph(javaDiff, [
    { file: 'src/LegacyHook.java', line: 55, libraryClass: 'org.yaml.snakeyaml.Yaml', libraryMethod: 'removedLegacyHook' }
  ]);
  assert.equal(brokenImpact.zeroBreakingImpactProven, false);
  assert.equal(brokenImpact.preemptiveTrackDEscalation, true);
  assert.equal(brokenImpact.impactedCallSites.length, 1);

  // TypeScript .d.ts + Python + Go apidiff parsers
  const tsOld = parseDtsApiSignatures('export declare class Axios {\n  get(url: string): Promise<any>;\n  legacyCancel(id: string): void;\n}');
  const tsNew = parseDtsApiSignatures('export declare class Axios {\n  get(url: string): Promise<any>;\n}');
  assert.equal(diffPublicApiSignatures(tsOld, tsNew).breakingChanges.length, 1);

  const pyOld = parsePythonApiSignatures('class Client:\n  def fetch(self, url):\n    pass\n  def old_stream(self):\n    pass\n');
  const pyNew = parsePythonApiSignatures('class Client:\n  def fetch(self, url):\n    pass\n');
  assert.equal(diffPublicApiSignatures(pyOld, pyNew).breakingChanges.length, 1);

  const goDiff = parseNativeAbiToolOutput('Incompatible changes:\n- Client.OldDial: removed\n', 'go-apidiff');
  assert.equal(goDiff.breakingChanges.length, 1);
});

test('v6-4: CISA SSVC + EPSS v4 Prioritizer (wired into SQLite ledger) + CycloneDX 1.6 CDXA & in-toto DSSE Attestations', () => {
  const actRes = evaluateCisaSsvcDecision({
    kev: true,
    epss: 0.91,
    cvss: 9.8,
    cweId: 'CWE-502',
    reachability: 'REACHABLE',
    hasPublicEndpoint: true,
    appTier: 1
  });
  assert.equal(actRes.decision, 'ACT');
  assert.equal(actRes.slaWindow, 'out-of-cycle');

  const downgradedRes = evaluateCisaSsvcDecision({
    kev: false,
    epss: 0.35,
    cvss: 8.2,
    cweId: 'CWE-400',
    reachability: 'UNREACHABLE',
    appTier: 2
  });
  assert.equal(downgradedRes.decision, 'TRACK');
  assert.equal(downgradedRes.reachabilityDowngraded, true);

  // Fail-closed: CWE-502 deserialization gadget is NOT auto-downgraded solely by static UNREACHABLE
  const deserGuard = evaluateCisaSsvcDecision({
    kev: false,
    epss: 0.85,
    cvss: 9.8,
    cweId: 'CWE-502',
    reachability: 'UNREACHABLE',
    appTier: 1
  });
  assert.equal(deserGuard.reachabilityDowngraded, false);
  assert.equal(deserGuard.decision, 'ACT');

  // Persist into SQLite ledger and confirm `ssvc_decision` is automatically computed & queried
  const tmpDir = makeTmpDir('foss-v6-ssvc-');
  try {
    const ledger = openCyberLedger(tmpDir);
    try {
      ledger.upsertAppResult({
        runId: 'run-v6-1',
        snapshotDate: '2026-12-19',
        app: {
          applicationId: 'hk-payments-core',
          appName: 'HK Payments Core',
          gitRepoUrl: 'https://git.internal/hk-payments-core.git',
          ecosystem: 'java-maven',
          tier: 1,
          hasPublicEndpoint: true,
          buildVerified: true,
          buildStatus: 'BUILD_VERIFIED_PASSED',
          findings: [
            {
              cveId: 'CVE-2026-9999',
              packageKey: 'org.yaml:snakeyaml',
              installedVersion: '1.33',
              targetVersion: '2.2',
              severity: 'CRITICAL',
              cvss: 9.8,
              kev: true,
              epss: 0.92,
              cwe: 'CWE-502',
              reachability: 'REACHABLE',
              track: 'MAJOR_UPGRADE_DEEP_DIVE',
              cleared: false
            }
          ]
        }
      });
      const latest = ledger.queryLatestByApp({ applicationId: 'hk-payments-core' });
      assert.equal(latest.applications.length, 1);
      assert.equal(latest.applications[0].findings[0].ssvcDecision, 'ACT');
    } finally {
      ledger.close();
    }

    // CycloneDX 1.6 CDXA + VEX + Ed25519 in-toto DSSE Attestation round-trip + tamper rejection
    const cdx = buildCycloneDx16WithCdxaAndVex({
      appName: 'hk-payments-core',
      appVersion: '2.1.0',
      commitSha: 'abc1234',
      buildVerified: true,
      iqReportUrl: 'https://iq.internal/ui/report/123',
      components: [{ name: 'snakeyaml', version: '2.2', purl: 'pkg:maven/org.yaml/snakeyaml@2.2' }],
      findings: [{ cveId: 'CVE-2026-9999', packageKey: 'org.yaml:snakeyaml', severity: 'CRITICAL', cvss: 9.8, cleared: true, ssvcDecision: 'ACT' }]
    });
    assert.equal(cdx.document.bomFormat, 'CycloneDX');
    assert.equal(cdx.document.specVersion, '1.6');
    assert.equal(cdx.document.declarations.standards.length, 3);
    assert.equal(cdx.document.vulnerabilities[0].analysis.state, 'resolved');

    const keys = generateEphemeralEd25519KeyPair();
    const outPath = path.join(tmpDir, 'remediation.intoto.jsonl');
    const dsse = emitInTotoDsseAttestation({
      outPath,
      subjectName: 'hk-payments-core',
      commitSha: 'abc1234',
      buildEvidence: { verified: true, exitCode: 0, command: 'mvn test' },
      ciGateResult: { passed: true },
      cyclonedxSha256: cdx.sha256,
      signingKeyPem: keys.privateKeyPem,
      keyId: keys.keyId
    });
    assert.equal(dsse.mode, 'ED25519_PEM');
    assert.ok(fs.existsSync(outPath));

    const verifyOk = verifyDsseAttestation(dsse.envelope, { publicKeyPem: keys.publicKeyPem });
    assert.equal(verifyOk.valid, true);
    assert.equal(verifyOk.signatureVerified, true);

    const tampered = {
      ...dsse.envelope,
      payload: Buffer.from(JSON.stringify({ ...dsse.statement, predicate: { buildVerified: false } })).toString('base64')
    };
    const verifyBad = verifyDsseAttestation(tampered, { publicKeyPem: keys.publicKeyPem });
    assert.equal(verifyBad.valid, false);
    assert.equal(verifyBad.signatureVerified, false);

    // HMAC-SHA256 mode
    const hmacDsse = emitInTotoDsseAttestation({
      subjectName: 'hk-payments-core',
      buildEvidence: { verified: true, exitCode: 0 },
      hmacSecret: 'bank-ci-hmac-secret'
    });
    assert.equal(verifyDsseAttestation(hmacDsse.envelope, { hmacSecret: 'bank-ci-hmac-secret' }).valid, true);
    assert.equal(verifyDsseAttestation(hmacDsse.envelope, { hmacSecret: 'wrong-secret' }).valid, false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('v6-5: MCP 2025-2026 outputSchema + structuredContent + FOSS_MCP_DEFERRED_TOOLS=1 + Track E Elicitation Form Mode', async () => {
  // 5a. Every tool schema has valid outputSchema while default count remains strictly 10
  assert.equal(FOSS_TOOL_SCHEMAS.length, 10);
  for (const t of FOSS_TOOL_SCHEMAS) {
    assert.equal(t.outputSchema?.type, 'object', `Tool ${t.name} must declare MCP outputSchema`);
  }

  // 5b. Deferred tool list & search helpers
  const deferredList = getDeferredMcpTools('all', { exposure: 'core' });
  assert.equal(deferredList.length, 3);
  assert.ok(deferredList.some((t) => t.name === 'foss_tool_search'));

  const searchRes = searchDeferredFossTools('openvex vex');
  assert.ok(searchRes.matchedCount >= 1);
  assert.equal(searchRes.tools[0].name, 'foss_vex');

  // 5c. Track E GR-008 MCP Elicitation Form Mode request/response round-trip
  const elicitReq = buildTrackEElicitationRequest({
    cveId: 'CVE-2022-1471',
    packageKey: 'org.yaml:snakeyaml',
    proposalPath: 'evidence/REMEDIATION_PLAN_PROPOSAL.md',
    virtualPatches: [{ kind: 'JVM_JEP290_SERIAL_FILTER' }]
  });
  assert.equal(elicitReq.method, 'elicitation/create');
  assert.equal(elicitReq.params.mode, 'form');
  assert.ok(elicitReq.params.requestedSchema.properties.selectedOption.enum.length >= 2);

  const approved = parseTrackEElicitationResponse({
    result: {
      action: 'accept',
      content: {
        selectedOption: elicitReq.params.requestedSchema.properties.selectedOption.enum[0],
        applyVirtualPatchInterim: true,
        approvalTicket: 'CHG0099123'
      }
    }
  });
  assert.equal(approved.approved, true);
  assert.equal(approved.approvalTicket, 'CHG0099123');

  const declined = parseTrackEElicitationResponse({ result: { action: 'decline' } });
  assert.equal(declined.approved, false);

  // 5d. Live MCP stdio server check under FOSS_MCP_DEFERRED_TOOLS=1
  const tmpWs = makeTmpDir('foss-v6-mcp-');
  try {
    const reqs = [
      JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18' } }),
      JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }),
      JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'foss_tool_search', arguments: { query: 'state' } } }),
      JSON.stringify({ jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'foss_state', arguments: { action: 'status', targetDir: tmpWs } } })
    ].join('\n') + '\n';

    const mcpRun = spawnSync(process.execPath, [path.resolve('harness/mcp-server.mjs')], {
      input: reqs,
      encoding: 'utf8',
      env: { ...process.env, FOSS_MCP_DEFERRED_TOOLS: '1', FOSS_WORKSPACE_DIR: tmpWs }
    });
    assert.equal(mcpRun.status, 0, mcpRun.stderr);
    const responses = mcpRun.stdout
      .trim()
      .split(/\r?\n/)
      .filter(Boolean)
      .map((l) => JSON.parse(l));
    const listResp = responses.find((r) => r.id === 2);
    assert.equal(listResp.result.tools.length, 3, 'FOSS_MCP_DEFERRED_TOOLS=1 must expose <= 3 bootstrap tools');
    const searchResp = responses.find((r) => r.id === 3);
    assert.equal(searchResp.result.isError, false);
    assert.ok(searchResp.result.structuredContent.matchedCount >= 1, 'tools/call must emit structuredContent');
    const stateResp = responses.find((r) => r.id === 4);
    assert.equal(stateResp.result.isError, false);
    assert.equal(typeof stateResp.result.structuredContent, 'object');
  } finally {
    fs.rmSync(tmpWs, { recursive: true, force: true });
  }
});

test('v6-6: SCIP Compiler-Exact Graph Importer + JFR & eBPF/Tetragon Layer-5 Runtime Reachability Parsers', () => {
  const tmpRepo = makeTmpDir('foss-v6-scip-');
  try {
    fs.mkdirSync(path.join(tmpRepo, 'src'), { recursive: true });
    fs.writeFileSync(
      path.join(tmpRepo, 'src', 'ParserService.java'),
      'package com.bank;\npublic class ParserService {\n  public Object parse(String raw) {\n    return mapper.readValue(raw, Map.class);\n  }\n}\n',
      'utf8'
    );
    const scipFixture = {
      metadata: { tool_info: { name: 'scip-java', version: '0.9.0' } },
      documents: [
        {
          relative_path: 'src/ParserService.java',
          language: 'java',
          symbols: [
            {
              symbol: 'scip-java maven com.bank/app 1.0.0 com/bank/ParserService#parse().',
              signature_documentation: { text: 'public Object parse(String raw)' }
            }
          ],
          occurrences: [
            {
              range: [2, 16, 21],
              symbol: 'scip-java maven com.bank/app 1.0.0 com/bank/ParserService#parse().',
              symbol_roles: 1 // Definition
            },
            {
              range: [3, 18, 27],
              symbol: 'scip-java maven com.fasterxml.jackson.core/jackson-databind 2.13.4 com/fasterxml/jackson/databind/ObjectMapper#readValue().',
              symbol_roles: 0 // Reference to external dep
            }
          ]
        }
      ]
    };

    const parsedSym = parseScipSymbolDescriptor(scipFixture.documents[0].occurrences[1].symbol);
    assert.equal(parsedSym.packageKey, 'com.fasterxml.jackson.core:jackson-databind');
    assert.equal(parsedSym.libraryMethod, 'readValue');
    assert.equal(parsedSym.isExternal, true);

    const impRes = importScipJsonToCodeGraph(tmpRepo, scipFixture, { ecosystem: 'java-maven' });
    assert.equal(impRes.importedFiles, 1);
    assert.equal(impRes.importedSymbols, 1);
    assert.equal(impRes.importedCallSites, 1);

    const lookup = queryCodeGraphBySymbol(tmpRepo, { query: 'readValue' });
    assert.ok(lookup.ftsMatches.length >= 1, 'SCIP-imported external call site must be searchable in code-graph.sqlite FTS5');
  } finally {
    fs.rmSync(tmpRepo, { recursive: true, force: true });
  }

  // JFR JSON runtime reachability parsing
  const jfrJson = JSON.stringify({
    recording: {
      events: [
        {
          type: 'jdk.ClassLoad',
          values: { loadedClass: { name: 'org/yaml/snakeyaml/Yaml' } }
        },
        {
          type: 'jdk.ExecutionSample',
          values: {
            stackTrace: {
              frames: [{ method: { type: { name: 'org/yaml/snakeyaml/Yaml' }, name: 'load' } }]
            }
          }
        }
      ]
    }
  });
  const jfrParsed = parseJfrAndEbpfRuntimeTrace(jfrJson);
  assert.equal(jfrParsed.recognized, true);
  assert.equal(jfrParsed.source, 'jfr-json');
  assert.ok(jfrParsed.loadedClasses.includes('org.yaml.snakeyaml.Yaml'));
  assert.ok(jfrParsed.executedSymbols.includes('org.yaml.snakeyaml.Yaml.load'));

  const jfrIngest = ingestRuntimeTrace(jfrJson, {
    finding: { packageKey: 'org.yaml:snakeyaml', importPrefixes: ['org.yaml.snakeyaml'], vulnerableSymbols: ['\\bload\\b'] }
  });
  assert.equal(jfrIngest.runtimeLoaded, true);

  // Cilium Tetragon eBPF NDJSON parsing
  const tetragonNdjson = [
    JSON.stringify({ process_uprobe: { function_name: 'lodash.template', binary: '/app/node_modules/lodash/lodash.js' } }),
    JSON.stringify({ process_loader: { path: '/app/node_modules/axios/index.js' } })
  ].join('\n');
  const ebpfParsed = parseJfrAndEbpfRuntimeTrace(tetragonNdjson);
  assert.equal(ebpfParsed.recognized, true);
  assert.equal(ebpfParsed.source, 'ebpf-tetragon');
  assert.ok(ebpfParsed.executedSymbols.includes('lodash.template'));
});

test('v6-7: OpenRewrite Declarative YAML LST Export + Track E Virtual-Patch Shims + Meta JiTTest Catching-Test Packet', () => {
  // 7a. OpenRewrite YAML export
  const ow = exportDistilledRuleAsOpenRewriteYaml({
    ruleId: 'javax-to-jakarta-servlet',
    packageKey: 'javax.servlet:javax.servlet-api',
    fromVersion: '4.0.1',
    toVersion: '6.0.0',
    cveId: 'CVE-2026-0001',
    operations: [
      { op: 'REPLACE_IMPORT', from: 'import javax.servlet.http.HttpServletRequest;', to: 'import jakarta.servlet.http.HttpServletRequest;' },
      { op: 'INSERT_IMPORT_IF_MISSING', importLine: 'import jakarta.servlet.ServletException;' },
      { op: 'REPLACE_LITERAL', from: 'new Yaml()', to: 'new Yaml(new SafeConstructor(new LoaderOptions()))' }
    ]
  });
  assert.equal(ow.mappedOperationsCount, 3);
  assert.ok(ow.yaml.includes('type: specs.openrewrite.org/v1beta/recipe'));
  assert.ok(ow.yaml.includes('org.openrewrite.java.ChangeType'));
  assert.ok(ow.yaml.includes('org.openrewrite.java.AddImport'));
  assert.ok(ow.yaml.includes('org.openrewrite.text.FindAndReplace'));

  // 7b. Track E Virtual-Patch Shims across Java (CWE-502), Node, Python + ModSecurity WAF
  const javaShims = generateTrackEVirtualPatchShims({
    finding: { cveId: 'CVE-2022-1471', packageKey: 'org.yaml:snakeyaml', cwe: 'CWE-502' },
    ecosystem: 'java-maven'
  });
  const javaKinds = new Set(javaShims.shims.map((s) => s.kind));
  assert.ok(javaKinds.has('JVM_JEP290_SERIAL_FILTER'));
  assert.ok(javaKinds.has('SPRING_ONCE_PER_REQUEST_FILTER'));
  assert.ok(javaKinds.has('MODSECURITY_WAF_SECRULE'));

  const nodeShims = generateTrackEVirtualPatchShims({
    finding: { cveId: 'CVE-2024-5555', packageKey: 'lodash', cwe: 'CWE-1321' },
    ecosystem: 'node-npm'
  });
  assert.ok(nodeShims.shims.some((s) => s.kind === 'EXPRESS_VIRTUAL_PATCH_MIDDLEWARE'));

  const pyShims = generateTrackEVirtualPatchShims({
    finding: { cveId: 'CVE-2024-6666', packageKey: 'pyyaml', cwe: 'CWE-502' },
    ecosystem: 'python-pip'
  });
  assert.ok(pyShims.shims.some((s) => s.kind === 'FLASK_BEFORE_REQUEST_GUARD'));

  // 7c. Meta JiTTest Catching-Test Packet (3-Zone Static-Prefix-First, Tier 2)
  const jit = buildJitCatchingTestPacket({
    cveId: 'CVE-2022-1471',
    packageKey: 'org.yaml:snakeyaml',
    fromVersion: '1.33',
    toVersion: '2.2',
    ecosystem: 'java-maven',
    blastScore: 72,
    gitDiff: '--- a/src/Config.java\n+++ b/src/Config.java\n- new Yaml().load(raw)\n+ new Yaml(new SafeConstructor(new LoaderOptions())).load(raw)',
    abiDiff: { impactedCallSites: [{ kind: 'METHOD_REMOVED', symbol: 'Yaml.<init>()' }] },
    codeGraphContext: { callSiteGraph: [{ file: 'src/Config.java', line: 12, libraryClass: 'Yaml', libraryMethod: 'load', args: [{ raw: 'raw' }] }] }
  });
  assert.equal(jit.modelTier, 'TIER_2_SYNTHESIS');
  assert.equal(jit.shouldTrigger, true);
  assert.ok(jit.compactPromptDigest.startsWith('[META JITTEST CATCHING TEST PACKET — STATIC PREFIX]'));
  assert.ok(jit.compactPromptDigest.includes('Yaml.<init>()'));
});

test('v6-8: Offline Model-Swap Eval Runner + CLI subcommands (ssvc, abi-diff, attest, export-openrewrite, eval)', async () => {
  const tmpDir = makeTmpDir('foss-v6-eval-');
  try {
    const ledger = openCyberLedger(path.join(tmpDir, 'ledger'));
    try {
      const evalRes = await runOfflineModelEvalSuite({ ledger });
      assert.equal(evalRes.promoted, true);
      assert.equal(evalRes.metrics.totalCases, 8);
      assert.equal(evalRes.metrics.passAt1Pct, 100);
      assert.equal(evalRes.metrics.policyFenceViolationPct, 0);
      const roiRows = ledger.queryLlmRoiByComponent();
      const totalLogged = roiRows.reduce((s, r) => s + Number(r.totalInvocations || 0), 0);
      assert.ok(totalLogged >= 8, 'Eval runs must log to SQLite llm_invocations');
    } finally {
      ledger.close();
    }

    // CLI smoke tests: ssvc & eval & export-openrewrite
    const ssvcCli = spawnSync(process.execPath, [
      path.resolve('harness/cli.mjs'),
      'ssvc',
      '--kev',
      '--epss', '0.92',
      '--cvss', '9.8',
      '--tier', '1',
      '--public'
    ], { encoding: 'utf8' });
    assert.equal(ssvcCli.status, 0, ssvcCli.stderr);
    assert.equal(JSON.parse(ssvcCli.stdout).decision, 'ACT');

    const evalCli = spawnSync(process.execPath, [path.resolve('harness/cli.mjs'), 'eval'], { encoding: 'utf8' });
    assert.equal(evalCli.status, 0, evalCli.stderr);
    assert.equal(JSON.parse(evalCli.stdout).promoted, true);

    const ruleJsonPath = path.join(tmpDir, 'rule.json');
    fs.writeFileSync(
      ruleJsonPath,
      JSON.stringify({
        ruleId: 'cli-test-rule',
        operations: [{ op: 'REPLACE_LITERAL', from: 'oldCall()', to: 'newCall()' }]
      }),
      'utf8'
    );
    const owCli = spawnSync(process.execPath, [
      path.resolve('harness/cli.mjs'),
      'export-openrewrite',
      '--rule', ruleJsonPath
    ], { encoding: 'utf8' });
    assert.equal(owCli.status, 0, owCli.stderr);
    assert.ok(JSON.parse(owCli.stdout).yaml.includes('specs.openrewrite.org/v1beta/recipe'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
