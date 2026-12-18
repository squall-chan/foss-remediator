import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import * as dotnetAdapter from '../../adapters/dotnet-nuget/adapter.mjs';
import { measureBlastRadius } from '../lib/blast-radius.mjs';
import {
  RECOVERY_ACTIONS,
  buildFailureReasoningPacket,
  normalizeBuildErrorSignature,
  runBestEffortBuildRecovery,
  validateRecoveryHypothesis
} from '../lib/build-failure-recovery.mjs';
import { buildCodeGraphSqlite } from '../lib/code-graph-sqlite.mjs';
import {
  DYNAMIC_PIVOTS,
  buildPassFeedbackPacket,
  runDynamicRemediationLoop,
  validateStrategyPivotDirective
} from '../lib/dynamic-remediation-loop.mjs';
import {
  GOLDEN_DIFF_CLASSES,
  captureGoldenMaster,
  classifyDeterministicHardBlockDiff,
  diffGoldenMaster,
  verifyGoldenMasterDiffTriage
} from '../lib/golden-master.mjs';
import { openCyberLedger } from '../lib/ledger-store.mjs';
import {
  analyzeCrossFilePropagation,
  enhanceReachabilityAsync,
  parseGoVulnCheckOutput
} from '../lib/native-reachability.mjs';
import { FAST_FAIL_BUILD_ABORT_RE, detectNexusQuarantine } from '../lib/nexus-quarantine.mjs';
import { evaluateBeforeTool, evaluateSessionCompletion } from '../lib/policy-engine.mjs';
import { runParallelPortfolio } from '../lib/portfolio-orchestrator.mjs';
import { buildRepoMap } from '../lib/repo-map.mjs';
import { OriginCircuitBreaker, fetchWithResilience } from '../lib/resilience.mjs';
import { fetchConfluencePage } from '../lib/sdlc-context.mjs';
import { createIqDiscoveryCoordinator } from '../lib/sonatype-iq-scanner.mjs';
import {
  PHASES,
  TRACKS,
  initSession,
  recordBuildVerification,
  registerCve,
  sealBaselineFiles
} from '../lib/state-machine.mjs';
import { executeFossTool } from '../lib/tool-dispatcher.mjs';
import { writeHumanReviewReport } from '../lib/evidence-bundler.mjs';
import {
  compileCertifiedOverlayToDb,
  validateOntologyConstraints
} from '../core/intelligence/cyber-ontology.mjs';
import {
  persistReachabilitySubgraph,
  seedSchedulerFromGraph,
  simulateUpgradeImpact
} from '../core/intelligence/graph-advisor.mjs';
import { runOntologyBootstrap } from '../core/intelligence/ontology-bootstrap.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '../..');

function mkTmp(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('w1-1 (P0-1, P0-2, P0-8): Policy engine blocks state.json tampering, enforces expanded CLI/manifest guards & STOP-003 BLOCK via Copilot Stop hook', async () => {
  const tmp = mkTmp('foss-w1-policy-');
  try {
    initSession(tmp, { ecosystem: 'java-maven' });
    registerCve(tmp, {
      cveId: 'CVE-2023-35116',
      packageKey: 'com.fasterxml.jackson.core:jackson-databind',
      installedVersion: '2.13.0',
      targetVersion: '2.15.4',
      track: TRACKS.MINOR_OR_PATCH_UPGRADE,
      phase: PHASES.REMEDIATED
    });

    // P0-1: Direct LLM writes to .foss-remediator/state.json and audit-log.jsonl MUST be blocked (GR-006)
    const stateWrite = evaluateBeforeTool({
      tool: 'edit',
      args: { filePath: path.join(tmp, '.foss-remediator', 'state.json'), newString: '{"humanApprovedPlan":true}' },
      cwd: tmp
    });
    assert.equal(stateWrite.allow, false);
    assert.equal(stateWrite.ruleId, 'GR-006');

    const auditWrite = evaluateBeforeTool({
      tool: 'apply_patch',
      args: { filePath: path.join(tmp, '.foss-remediator', 'audit-log.jsonl'), newString: '' },
      cwd: tmp
    });
    assert.equal(auditWrite.allow, false);
    assert.equal(auditWrite.ruleId, 'GR-006');

    // Evidence markdown writes remain permitted
    const evWrite = evaluateBeforeTool({
      tool: 'write',
      args: { filePath: path.join(tmp, '.foss-remediator', 'evidence', 'NOTES.md'), content: '# Notes' },
      cwd: tmp
    });
    assert.equal(evWrite.allow, true);

    // P0-8: Expanded FORBIDDEN_CMD_PATTERNS block short flags & polyglot test-skips
    for (const cmd of [
      'git commit -nm "bypass"',
      'git push -f origin main',
      './gradlew build -x test',
      'mvn test -DfailIfNoTests=false',
      'mvn verify -DskipITs',
      'npm test -- --passWithNoTests',
      'go test -skip TestCritical ./...'
    ]) {
      const dec = evaluateBeforeTool({ tool: 'bash', args: { command: cmd }, cwd: tmp });
      assert.equal(dec.allow, false, `Command should be blocked by GR-003: ${cmd}`);
      assert.equal(dec.ruleId, 'GR-003');
    }

    // P0-2: STOP-003 is BLOCK and enforced by harness/copilot-hook.mjs stop phase!
    writeHumanReviewReport(tmp);
    const stopBlocked = evaluateSessionCompletion(tmp);
    assert.equal(stopBlocked.readyToComplete, false);
    assert.ok(stopBlocked.issues.some((i) => i.ruleId === 'STOP-003' && i.severity === 'BLOCK'));

    const hookScript = path.join(ROOT, 'harness', 'copilot-hook.mjs');
    const hookDenied = spawnSync(process.execPath, [hookScript, 'stop'], {
      input: JSON.stringify({ cwd: tmp, session_id: 's-stop-1' }),
      encoding: 'utf8'
    });
    assert.equal(hookDenied.status, 2, 'Copilot Stop hook must exit 2 when STOP-003 blocks');
    assert.match(hookDenied.stdout, /STOP-003/);

    recordBuildVerification(tmp, { attempted: true, verified: true, status: 'BUILD_PASSED', exitCode: 0, command: 'mvn test' });
    const hookAllowed = spawnSync(process.execPath, [hookScript, 'stop'], {
      input: JSON.stringify({ cwd: tmp, session_id: 's-stop-2' }),
      encoding: 'utf8'
    });
    assert.equal(hookAllowed.status, 0, 'Copilot Stop hook must allow once real build evidence is recorded');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('w1-2 (P0-3, P0-4, P0-12, P0-13): OODA eol.safe/UPDATE_VERSION/FTS5 flywheel, Policy Fence untrusted flags, real repoMapSlices & fileEdits rollback', async () => {
  const tmp = mkTmp('foss-w1-ooda-rec-');
  const dbPath = path.join(tmp, 'ledger.sqlite');
  try {
    // Prepare Java fixture with a source file & pom.xml
    fs.mkdirSync(path.join(tmp, 'src', 'main', 'java', 'com', 'bank'), { recursive: true });
    fs.writeFileSync(
      path.join(tmp, 'pom.xml'),
      '<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter</artifactId><version>2.7.18</version></dependency></dependencies></project>',
      'utf8'
    );
    const srcFile = path.join(tmp, 'src', 'main', 'java', 'com', 'bank', 'OrderService.java');
    const originalSrc = [
      'package com.bank;',
      'import com.fasterxml.jackson.databind.ObjectMapper;',
      'public class OrderService {',
      '  public String parse(String raw) throws Exception {',
      '    ObjectMapper m = new ObjectMapper();',
      '    return m.readValue(raw, String.class);',
      '  }',
      '}'
    ].join('\n');
    fs.writeFileSync(srcFile, originalSrc, 'utf8');
    buildCodeGraphSqlite(tmp, { ecosystem: 'java-maven' });
    const repoMap = buildRepoMap(tmp, { ecosystem: 'java-maven' });

    // P0-13: buildFailureReasoningPacket populates non-empty repoMapSlices from sl.snippets + code-graph.sqlite!
    const bfPacket = buildFailureReasoningPacket({
      repoDir: tmp,
      appName: 'order-svc',
      ecosystem: 'java-maven',
      buildError: 'COMPILATION ERROR: cannot find symbol method readValue',
      appliedCves: [
        {
          cveId: 'CVE-2022-42003',
          packageKey: 'com.fasterxml.jackson.core:jackson-databind',
          installedVersion: '2.13.0',
          targetVersion: '2.15.4',
          importPrefixes: ['com.fasterxml.jackson.databind']
        }
      ],
      repoMap
    });
    assert.ok(bfPacket.repoMapSlices.length >= 1, 'repoMapSlices must be populated from sl.snippets / code-graph.sqlite');
    assert.match(bfPacket.repoMapSlices[0].snippet, /ObjectMapper|readValue/);

    // P0-4: Untrusted hypothesis JSON CANNOT self-authorize allowUnlistedVersion or majorApproved!
    const selfBypass = validateRecoveryHypothesis({
      hypothesis: {
        action: RECOVERY_ACTIONS.UPGRADE_TO_LATEST_SAFE_MINOR,
        allowUnlistedVersion: true,
        majorApproved: true,
        changes: [{ packageKey: 'com.evil:hallucinated-lib', targetVersion: '9.9.9' }]
      },
      packet: bfPacket
    });
    assert.equal(selfBypass.valid, false, 'Untrusted hypothesis.allowUnlistedVersion must be rejected');

    const majorSelfBypass = validateRecoveryHypothesis({
      hypothesis: {
        action: RECOVERY_ACTIONS.UPGRADE_TO_LATEST_SAFE_MINOR,
        majorApproved: true,
        changes: [{ packageKey: 'com.fasterxml.jackson.core:jackson-databind', targetVersion: '3.0.0' }]
      },
      packet: {
        ...bfPacket,
        verifiedCandidateMenu: {
          'com.fasterxml.jackson.core:jackson-databind': {
            installedVersion: '2.13.0',
            sameMajorCandidateLadder: ['2.15.4', '3.0.0']
          }
        }
      }
    });
    assert.equal(majorSelfBypass.valid, false, 'Untrusted hypothesis.majorApproved must be rejected by GR-007');
    assert.ok(majorSelfBypass.violations.some((v) => /GR-007/.test(v)));

    // P0-12: Failed SURGICAL_CALLSITE_FIX rolls back fileEdits cleanly!
    const failedRec = await runBestEffortBuildRecovery({
      repoDir: tmp,
      appName: 'order-svc',
      ecosystem: 'java-maven',
      appliedCves: [
        { cveId: 'CVE-2022-42003', packageKey: 'com.fasterxml.jackson.core:jackson-databind', installedVersion: '2.13.0', targetVersion: '2.15.4' }
      ],
      initialBuildResult: { passed: false, error: 'COMPILATION ERROR: cannot find symbol method readValue' },
      buildProbe: async () => ({ passed: false, error: 'COMPILATION ERROR: still failing' }),
      repoMap,
      maxHypotheses: 1,
      reasonerCallback: async () => ({
        action: RECOVERY_ACTIONS.SURGICAL_CALLSITE_FIX,
        fileEdits: [{ path: 'src/main/java/com/bank/OrderService.java', target: 'readValue', replacement: 'brokenCall' }]
      })
    });
    assert.equal(failedRec.recovered, false);
    assert.equal(fs.readFileSync(srcFile, 'utf8'), originalSrc, 'Failed Stage-2 fileEdits must roll back cleanly');

    // P0-3: OODA validateStrategyPivotDirective catches imminent EOL (eol.safe === false), unlisted packages & path traversal
    const oodaPkt = buildPassFeedbackPacket({
      repoDir: tmp,
      appName: 'order-svc',
      ecosystem: 'java-maven',
      buildError: 'NoSuchMethodError: com.fasterxml.jackson.core:jackson-core:2.13.0 incompatible',
      activeCves: [{ cveId: 'CVE-2022-42003', packageKey: 'org.springframework.boot:spring-boot-starter', installedVersion: '2.7.18', targetVersion: '2.7.18' }],
      verifiedCandidateMenu: {
        'org.springframework.boot:spring-boot-starter': {
          installedVersion: '2.7.18',
          availableVersions: ['2.7.18']
        }
      }
    });
    // Canonical bf- signature matches normalizeBuildErrorSignature()
    const canonicalSig = normalizeBuildErrorSignature({
      archetype: oodaPkt.errorArchetype,
      error: 'NoSuchMethodError: com.fasterxml.jackson.core:jackson-core:2.13.0 incompatible',
      implicatedPackages: oodaPkt.implicatedPackages
    });
    assert.equal(oodaPkt.errorSignatureId, canonicalSig.signatureId, 'OODA & Build Recovery must share canonical bf- signature IDs');

    const eolReject = validateStrategyPivotDirective({
      directive: {
        pivot: DYNAMIC_PIVOTS.PIVOT_COMPANION_ALIGNMENT,
        changes: [{ packageKey: 'ORG.SPRINGFRAMEWORK.BOOT:SPRING-BOOT-STARTER', targetVersion: '2.7.18' }]
      },
      packet: oodaPkt,
      referenceDate: '2026-12-18',
      minEolMonths: 3,
      eolCatalog: {
        packages: {
          'org.springframework.boot:spring-boot-starter': {
            lines: { '2.7': { eolDate: '2023-11-24', status: 'eol' } }
          }
        }
      }
    });
    assert.equal(eolReject.valid, false, 'GR-009 imminent-EOL check in OODA must trigger on eol.safe === false');
    assert.ok(eolReject.violations.some((v) => /GR-009 IMMINENT_EOL/.test(v)));

    const unlistedReject = validateStrategyPivotDirective({
      directive: {
        pivot: DYNAMIC_PIVOTS.PIVOT_COMPANION_ALIGNMENT,
        changes: [{ packageKey: 'com.fake:unknown-pkg', targetVersion: '1.2.3' }],
        fileEdits: [{ path: '../outside.java', target: 'a', replacement: 'b' }]
      },
      packet: oodaPkt
    });
    assert.equal(unlistedReject.valid, false);
    assert.ok(unlistedReject.violations.some((v) => /UNVERIFIED_PACKAGE/.test(v)));
    assert.ok(unlistedReject.violations.some((v) => /path-traversal/.test(v)));

    // P0-11 & P0-12: OODA passes action: 'UPDATE_VERSION' to adapter AND saves canonical FTS5 recipe readable by Stage 0A!
    const ledger = openCyberLedger(null, { dbPath });
    try {
      const seenActions = [];
      let digestSawViolations = false;
      let turn = 0;
      const oodaRes = await runDynamicRemediationLoop({
        repoDir: tmp,
        applicationId: 'order-svc',
        appName: 'order-svc',
        ecosystem: 'java-maven',
        ledger,
        adapter: {
          remediate: async (_dir, plan) => {
            seenActions.push(plan.action);
            return { applied: plan.action === 'UPDATE_VERSION' };
          }
        },
        activeCves: [
          { cveId: 'CVE-2022-42003', packageKey: 'com.fasterxml.jackson.core:jackson-databind', installedVersion: '2.13.0', targetVersion: '2.15.4' }
        ],
        nexusVersionMap: {
          'com.fasterxml.jackson.core:jackson-databind': { availableVersions: ['2.15.4'] },
          'com.fasterxml.jackson.core:jackson-core': { availableVersions: ['2.15.4'] }
        },
        initialBuildResult: { passed: false, exitCode: 1, error: 'NoSuchMethodError: com.fasterxml.jackson.core:jackson-core:2.13.0 skew' },
        buildProbe: async () => ({ passed: seenActions.includes('UPDATE_VERSION'), exitCode: seenActions.includes('UPDATE_VERSION') ? 0 : 1, error: 'skew' }),
        architectCallback: async (pkt) => {
          turn += 1;
          if (turn === 1) return { pivot: DYNAMIC_PIVOTS.PIVOT_COMPANION_ALIGNMENT, skipTests: true };
          digestSawViolations = /Prior Policy Fence Rejection/.test(pkt.compactPromptDigest || '');
          return {
            pivot: DYNAMIC_PIVOTS.PIVOT_COMPANION_ALIGNMENT,
            changes: [{ packageKey: 'com.fasterxml.jackson.core:jackson-core', targetVersion: '2.15.4' }],
            rationale: 'Align companion jackson-core'
          };
        }
      });
      assert.equal(oodaRes.recovered, true);
      assert.equal(digestSawViolations, true, 'Policy fence rejections must refresh compactPromptDigest');
      assert.ok(seenActions.includes('UPDATE_VERSION'), 'OODA must invoke adapter.remediate with action UPDATE_VERSION');

      // Confirm unified FTS5 recipe is persisted under BUILD_ERROR_SIG with canonical RECOVERY_ACTIONS
      const row = ledger.db
        .prepare(`SELECT doc_type, content FROM knowledge_docs WHERE doc_type = 'BUILD_ERROR_SIG'`)
        .get();
      assert.ok(row, 'OODA green pivot must write verified recipe to knowledge_docs (BUILD_ERROR_SIG)');
      assert.match(row.content, /ALIGN_COMPANION_OR_TRANSITIVE_MINOR/);
    } finally {
      ledger.close();
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('w1-3 (P0-5, P0-7, P0-8, P0-9, P0-14, P0-15): Dotnet real runner, reachability NDJSON/async/comments, untracked blast-radius, +/-3 quarantine, golden-master scenario & breaker.origins', async () => {
  const tmp = mkTmp('foss-w1-sensors-');
  try {
    // P0-5: dotnet-nuget never fabricates blueprint: true pass when dotnet is missing or failing!
    const netDir = path.join(tmp, 'net-app');
    fs.mkdirSync(path.join(netDir, 'src', 'Api'), { recursive: true });
    fs.writeFileSync(
      path.join(netDir, 'Directory.Packages.props'),
      '<Project><ItemGroup><PackageVersion Include="Newtonsoft.Json" Version="12.0.3" /></ItemGroup></Project>',
      'utf8'
    );
    fs.writeFileSync(
      path.join(netDir, 'src', 'Api', 'Api.csproj'),
      '<Project><ItemGroup><PackageReference Include="Newtonsoft.Json" /></ItemGroup></Project>',
      'utf8'
    );
    const netInv = await dotnetAdapter.inventory(netDir);
    assert.equal(netInv.components[0].version, '12.0.3', 'Must resolve Central Package Management from Directory.Packages.props');
    const netVerifyFail = await dotnetAdapter.verify(netDir, {
      spawnImpl: async () => ({ status: 1, stdout: '', stderr: '', error: Object.assign(new Error('spawn dotnet ENOENT'), { code: 'ENOENT' }) })
    });
    assert.equal(netVerifyFail.passed, false);
    assert.equal(netVerifyFail.toolMissing, true);
    assert.equal(netVerifyFail.blueprint, undefined);

    // P0-7: parseGoVulnCheckOutput isolates per-CVE findings; comment-stripped Layer 2; enhanceReachabilityAsync recomputes verdictLevel/vexEligible!
    const goNdjson = [
      JSON.stringify({ osv: { id: 'GO-2024-1111', aliases: ['CVE-2024-1111'] } }),
      JSON.stringify({ osv: { id: 'GO-2024-2222', aliases: ['CVE-2024-2222'] } }),
      JSON.stringify({ finding: { osv: 'GO-2024-1111', trace: [{ module: 'example.com/app', function: 'HandleReq', position: { filename: 'main.go' } }] } }),
      JSON.stringify({ finding: { osv: 'GO-2024-2222', trace: [{ module: 'example.com/dep' }] } })
    ].join('\n');
    assert.equal(parseGoVulnCheckOutput(goNdjson, 'CVE-2024-1111').reachable, true);
    assert.equal(parseGoVulnCheckOutput(goNdjson, 'CVE-2024-2222').reachable, false, 'Unrelated CVE frames must NOT taint CVE-2024-2222');

    // enhanceReachabilityAsync must recompute verdictLevel, vexEligible & deadRemovalEligible when govulncheck upgrades UNREACHABLE -> REACHABLE!
    const asyncEnhanced = await enhanceReachabilityAsync({
      repoDir: tmp,
      ecosystem: 'go-mod',
      finding: { cveId: 'CVE-2024-1111', packageKey: 'example.com/dep' },
      baseReachability: { status: 'UNREACHABLE', confidence: 0.9, packageReferenceCount: 1, transitiveDependents: 0, evidence: [] },
      enableNativeTools: true,
      scanContext: {
        getOrCompute: (key, fn) => (key === 'native:govulncheck' ? Promise.resolve(goNdjson) : fn())
      }
    });
    assert.equal(asyncEnhanced.status, 'REACHABLE');
    assert.equal(asyncEnhanced.verdictLevel, 'PROVEN_REACHABLE');
    assert.equal(asyncEnhanced.vexEligible, false, 'Async upgrade to REACHABLE must flip vexEligible -> false');
    assert.equal(asyncEnhanced.deadRemovalEligible, false);

    // Layer 2 comment stripping
    const l2Dir = path.join(tmp, 'l2-app');
    fs.mkdirSync(path.join(l2Dir, 'src'), { recursive: true });
    fs.writeFileSync(path.join(l2Dir, 'src', 'wrapper.js'), 'import yaml from "js-yaml";\nexport const w = yaml;\n', 'utf8');
    fs.writeFileSync(path.join(l2Dir, 'src', 'caller.js'), 'import { w } from "./wrapper";\n// yaml.load(untrusted) commented out!\n/* yaml.load(block) */\nexport const ok = 1;\n', 'utf8');
    const l2Map = buildRepoMap(l2Dir, { ecosystem: 'node-npm' });
    const l2 = analyzeCrossFilePropagation({
      repoDir: l2Dir,
      repoMap: l2Map,
      finding: { packageKey: 'js-yaml', importPrefixes: ['js-yaml'], vulnerableSymbols: ['yaml\\.load'] },
      baseReachability: { evidence: [{ file: 'src/wrapper.js', kind: 'import-or-ref' }] }
    });
    assert.equal(l2.hits.length, 0, 'Commented-out symbols in caller file must NOT trigger Layer 2 cross-file hit');

    // P0-8: Untracked newly created non-test files + untracked sealed test tamper caught in measureBlastRadius (git repo)
    const gitRepo = path.join(tmp, 'git-blast');
    fs.mkdirSync(path.join(gitRepo, 'src'), { recursive: true });
    fs.writeFileSync(path.join(gitRepo, 'src', 'app.js'), 'export const a = 1;\n', 'utf8');
    execFileSync('git', ['init'], { cwd: gitRepo, stdio: 'ignore' });
    execFileSync('git', ['config', 'user.email', 'test@bank.local'], { cwd: gitRepo, stdio: 'ignore' });
    execFileSync('git', ['config', 'user.name', 'Tester'], { cwd: gitRepo, stdio: 'ignore' });
    execFileSync('git', ['add', '.'], { cwd: gitRepo, stdio: 'ignore' });
    execFileSync('git', ['commit', '-m', 'init'], { cwd: gitRepo, stdio: 'ignore' });
    initSession(gitRepo, { ecosystem: 'node-npm' });
    registerCve(gitRepo, { cveId: 'CVE-2024-1', packageKey: 'lodash', track: TRACKS.MINOR_OR_PATCH_UPGRADE, phase: PHASES.TRIAGED });
    fs.mkdirSync(path.join(gitRepo, 'tests'), { recursive: true });
    const untrackedTest = path.join(gitRepo, 'tests', 'baseline.test.js');
    fs.writeFileSync(untrackedTest, 'test("ok", () => {});\n', 'utf8');
    sealBaselineFiles(gitRepo, 'CVE-2024-1', ['tests/baseline.test.js']);
    // Now tamper with untracked sealed baseline test AND create 2 untracked non-test files!
    fs.writeFileSync(untrackedTest, '// weakened\n', 'utf8');
    fs.writeFileSync(path.join(gitRepo, 'src', 'extra1.js'), 'export const x = 1;\n', 'utf8');
    fs.writeFileSync(path.join(gitRepo, 'src', 'extra2.js'), 'export const y = 2;\n', 'utf8');
    const br = measureBlastRadius(gitRepo, {
      policy: { maxNonTestFiles: 1, maxNetLines: 150 },
      sealedBaselineFiles: ['tests/baseline.test.js']
    });
    assert.equal(br.passed, false);
    assert.equal(br.nonTestFiles.length, 2, 'Untracked non-test files must count against GR-005');
    assert.equal(br.sealedViolations.length, 1, 'Tampered untracked sealed baseline test must trigger GR-002');

    // P0-9: extractQuarantinedArtifacts scopes to +/-3 lines around 403/quarantine (never poisons healthy artifacts!)
    const bigLog = [
      '[INFO] Downloaded org.apache.commons:commons-lang3:jar:3.14.0 cleanly',
      ...Array.from({ length: 12 }, (_, i) => `[INFO] Compiling module ${i}`),
      '[ERROR] Failed to execute goal: Could not transfer artifact org.yaml:snakeyaml:jar:2.0 from nexus: status code: 403, Forbidden quarantined'
    ].join('\n');
    const qDet = detectNexusQuarantine({ output: bigLog, ecosystem: 'java-maven' });
    assert.equal(qDet.quarantined, true);
    assert.ok(qDet.quarantinedArtifacts.includes('org.yaml:snakeyaml@2.0'));
    assert.ok(!qDet.quarantinedArtifacts.includes('org.apache.commons:commons-lang3@3.14.0'), 'Healthy artifact >3 lines away must NOT be quarantined');
    assert.equal(FAST_FAIL_BUILD_ABORT_RE.test('[INFO] MockHttpClientTest asserted HTTP error 403 on unauthorized API route'), false, 'Normal unit test mentioning HTTP error 403 must not trigger fast-fail build abort');

    // P0-15: Golden Master attaches scenario + isExploitScenario so 200->400 security rejection is NOT falsely hard-blocked, and hard.code is defined!
    const gmBase = path.join(tmp, 'base.json');
    const gmCand = path.join(tmp, 'cand.json');
    captureGoldenMaster(gmBase, [
      { scenario: 'exploit_yaml_gadget_payload', status: 200, body: 'executed' },
      { scenario: 'normal_fx_quote', status: 200, amount: '100.50' }
    ]);
    captureGoldenMaster(gmCand, [
      { scenario: 'exploit_yaml_gadget_payload', status: 400, body: 'blocked' },
      { scenario: 'normal_fx_quote', status: 200, amount: '100.5' }
    ]);
    const gmDiff = diffGoldenMaster(gmBase, gmCand);
    const exploitStatusDiff = gmDiff.diffs.find((d) => d.scenario === 'exploit_yaml_gadget_payload' && d.path.endsWith('.status'));
    const precisionDiff = gmDiff.diffs.find((d) => d.scenario === 'normal_fx_quote' && d.path.endsWith('.amount'));
    assert.equal(classifyDeterministicHardBlockDiff(exploitStatusDiff).hardBlocked, false, 'Exploit scenario 200->400 rejection must NOT be falsely hard-blocked');
    assert.equal(classifyDeterministicHardBlockDiff(precisionDiff).hardBlocked, true, 'Financial precision drift 100.50->100.5 MUST hard-block');
    const triageCheck = verifyGoldenMasterDiffTriage({
      diffResult: gmDiff,
      triage: {
        classifications: gmDiff.diffs.map((d) => ({
          path: d.path,
          classification: GOLDEN_DIFF_CLASSES.BENIGN_COSMETIC_OR_WORDING,
          rationale: 'claiming benign'
        }))
      }
    });
    assert.equal(triageCheck.verified, false);
    assert.ok(triageCheck.violations.some((v) => v.includes('HARD_BLOCK_FINANCIAL_PRECISION_DRIFT') && !v.includes('undefined')));

    // P0-14: Aborted HALF_OPEN probe releases halfOpenInFlight via breaker.origins (zero permanent lockout!)
    let nowVal = 1000;
    const breaker = new OriginCircuitBreaker({ failureThreshold: 1, cooldownMs: 500, nowFn: () => nowVal });
    breaker.recordFailure('https://iq.bank.internal', { hard: true });
    nowVal = 2000; // enters HALF_OPEN
    const ac = new AbortController();
    await assert.rejects(
      () =>
        fetchWithResilience(
          'https://iq.bank.internal/api/v2/applications',
          {},
          {
            circuitBreaker: breaker,
            signal: ac.signal,
            maxAttempts: 1,
            fetchImpl: async (_url, { signal }) =>
              new Promise((_res, rej) => {
                ac.abort(new Error('caller cancelled'));
                rej(signal.reason || new Error('AbortError'));
              })
          }
        )
    );
    assert.equal(breaker.origins.get('https://iq.bank.internal').halfOpenInFlight, 0, 'Aborted HALF_OPEN probe must release halfOpenInFlight slot');

    // P0-14b: quarantineHydratedBases must NOT poison cache when initial fetch fails!
    let qCalls = 0;
    const coord = createIqDiscoveryCoordinator({ quarantineRegistry: { hydrateFromIqQuarantineReport: () => ({ added: 1 }) } });
    const failFetch = async () => {
      qCalls += 1;
      if (qCalls === 1) return { ok: false, status: 404, text: async () => 'Not Ready' };
      return { ok: true, status: 200, text: async () => JSON.stringify({ results: [] }) };
    };
    const r1 = await coord.prefetchQuarantineRegistry({ iqServerUrl: 'https://iq.bank.internal', fetchImpl: failFetch });
    assert.equal(r1.loaded, false);
    const r2 = await coord.prefetchQuarantineRegistry({ iqServerUrl: 'https://iq.bank.internal', fetchImpl: failFetch });
    assert.equal(r2.loaded, true, 'Transient failure on quarantine prefetch must allow retry on subsequent call');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('w1-4 (P0-10, P0-11, P0-16, P0-17, P0-18): Confluence REST fullText, Hyper-V ledger staging, Lane 4 analysis-store views, graph/ONT-C02/C04 & overlay prune', async () => {
  const tmp = mkTmp('foss-w1-wiring-');
  try {
    // P0-10: Legacy .opencode/tools/*.ts deleted; v2 plugin delegates to FOSS_TOOL_SCHEMAS; tool-dispatcher exposes v5 verifiers
    assert.equal(fs.existsSync(path.join(ROOT, '.opencode', 'tools')), false, 'Dead legacy .opencode/tools/ must be removed');
    const v2PluginSrc = fs.readFileSync(path.join(ROOT, '.opencode', 'plugins', 'foss-guardrail.ts'), 'utf8');
    assert.ok(v2PluginSrc.includes('for (const def of FOSS_TOOL_SCHEMAS)'), 'v2 plugin must iterate FOSS_TOOL_SCHEMAS');
    assert.ok(v2PluginSrc.split(/\r?\n/).length < 140, 'v2 plugin must stay concise without duplicated tool handlers');

    const dispRes = await executeFossTool(
      'foss_audit',
      {
        action: 'build-pass-feedback',
        targetDir: ROOT,
        payloadJson: JSON.stringify({ appName: 'demo', ecosystem: 'java-maven', buildError: 'COMPILATION ERROR: cannot find symbol' })
      },
      ROOT
    );
    assert.equal(dispRes.errorArchetype, 'BINARY_API_INCOMPATIBILITY');

    // P0-16: fetchConfluencePage returns fullText (> 1800 chars) and runOntologyBootstrap reads fetched.page.* cleanly!
    const longTable =
      '# HK FOSS SLA Policy\n\n' +
      'Background context. '.repeat(120) +
      '\n\n| Severity | Max Remediation Days | Asset Tier |\n| :--- | :---: | :---: |\n| CRITICAL | 7 | Tier 1 |\n| HIGH | 30 | Tier 2 |\n';
    const confUrl = 'https://confluence.bank.internal/rest/api/content/991001';
    const mockConfFetch = async () => ({
      ok: true,
      status: 200,
      text: async () =>
        JSON.stringify({
          id: '991001',
          title: 'HK FOSS Remediation SLA Standard',
          space: { key: 'CYBER' },
          version: { number: 4 },
          body: { storage: { value: longTable } }
        })
    });
    const fetchedPage = await fetchConfluencePage(confUrl, { fetchImpl: mockConfFetch });
    assert.equal(fetchedPage.loaded, true);
    assert.ok(fetchedPage.page.fullText.length > 2000, 'fullText must not be truncated at 1800 chars');

    const ontDir = path.join(tmp, 'ontology-rest');
    const boot = await runOntologyBootstrap({
      ontologyDir: ontDir,
      seedUrls: [confUrl],
      fetchImpl: mockConfFetch
    });
    assert.equal(boot.draft.auditSummary.pagesAccepted, 1);
    assert.ok(boot.draft.slaMatrix.length >= 1, 'REST bootstrap must parse tables past char 1800 from fetched.page.fullText');

    // P0-17: Hyper-V stageLocallyOnFastFs copies staged SQLite cleanly back to mounted path on close() & durable_steps index filters RUNNING
    const stagedDbPath = path.join(tmp, 'mounted-vol', 'cyber-ledger.sqlite');
    const stagedLedger = openCyberLedger(null, { dbPath: stagedDbPath, sqliteStrategy: { stageLocallyOnFastFs: true } });
    const idxSql = stagedLedger.db
      .prepare(`SELECT sql FROM sqlite_master WHERE type = 'index' AND name = 'idx_durable_steps_lease'`)
      .get()?.sql;
    assert.match(idxSql || '', /WHERE status = 'RUNNING'/i);
    stagedLedger.upsertAppResult({
      runId: 'r-stage',
      snapshotDate: '2026-12-18',
      taskType: 'foss-remediation',
      app: { applicationId: 'staged-app', appName: 'staged-app', gitRepoUrl: 'https://git/staged.git', casCacheHit: true, findings: [] }
    });
    stagedLedger.close();
    assert.ok(fs.existsSync(stagedDbPath), 'Staged SQLite DB must sync back to mounted path on close()');
    const verifyStaged = openCyberLedger(null, { dbPath: stagedDbPath, readonly: true });
    try {
      const snap = verifyStaged.db.prepare(`SELECT cas_hit FROM app_snapshots WHERE application_id = 'staged-app'`).get();
      assert.equal(snap.cas_hit, 1, 'casCacheHit must persist as cas_hit = 1');
    } finally {
      verifyStaged.close();
    }

    // P0-17 + P0-11: runParallelPortfolio opens ledger BEFORE DAG planning, passes ledger to Lane 4, and populates v_agent_* views!
    const javaApp = path.join(tmp, 'java-remit');
    fs.cpSync(path.join(ROOT, 'examples', 'java-springboot-remittance'), javaApp, {
      recursive: true,
      filter: (s) => !s.includes('.foss-remediator') && !s.includes('target')
    });
    const csvPath = path.join(tmp, 'portfolio.csv');
    fs.writeFileSync(
      csvPath,
      'repo_url,app_name,cve_id,package_key,installed_version,fixed_version,severity\n' +
        'https://git.internal/remit.git,remit-svc,CVE-2022-1471,org.yaml:snakeyaml,1.33,2.0,CRITICAL\n',
      'utf8'
    );
    const portfolioDbPath = path.join(tmp, 'portfolio-data', 'cyber-ledger.sqlite');
    const pRes = await runParallelPortfolio({
      csvPath,
      repoMap: { 'https://git.internal/remit.git': javaApp },
      workRoot: path.join(tmp, 'work'),
      outDir: path.join(tmp, 'out'),
      dbPath: portfolioDbPath,
      offline: true,
      verifyBuild: true,
      baselineProbe: async () => ({ passed: true, exitCode: 0, output: 'ok' }),
      postBuildProbe: async () => ({ passed: true, exitCode: 0, output: 'ok' })
    });
    assert.equal(pRes.metrics.succeededApps, 1);
    const checkDb = openCyberLedger(null, { dbPath: portfolioDbPath, readonly: true });
    try {
      const archCtx = checkDb.getAgentSemanticContext({ role: 'architect', applicationId: 'remit-svc', cveId: 'CVE-2022-1471' });
      assert.equal(archCtx.source, 'MATERIALIZED_SNAPSHOT', 'Lane 4 must materialize mv_agent_context_snapshots in production runs');
      const runCount = checkDb.db.prepare(`SELECT COUNT(*) AS c FROM analysis_runs`).get().c;
      const dossierCount = checkDb.db.prepare(`SELECT COUNT(*) AS c FROM analysis_reachability_dossiers`).get().c;
      assert.ok(runCount >= 1 && dossierCount >= 1, 'Lane 4 must persist analysis_runs & analysis_reachability_dossiers');
    } finally {
      checkDb.close();
    }

    // P0-18: seedSchedulerFromGraph avoids substring false positives, simulateUpgradeImpact scopes to ecosystem, ONT-C02/C04 & overlay prune!
    const gLedger = openCyberLedger(null, { dbPath: path.join(tmp, 'graph-p018.sqlite') });
    try {
      // 'core' app must NOT falsely match 'org.springframework:spring-core'
      gLedger.upsertAppResult({
        runId: 'g1',
        snapshotDate: '2026-12-18',
        app: { applicationId: 'core', appName: 'core', gitRepoUrl: 'https://git/core', tier: 2, findings: [] }
      });
      gLedger.upsertAppResult({
        runId: 'g1',
        snapshotDate: '2026-12-18',
        app: {
          applicationId: 'payments-api',
          appName: 'payments-api',
          gitRepoUrl: 'https://git/payments-api',
          tier: 1,
          parentBoms: [{ packageKey: 'org.springframework:spring-core', version: '6.1.0', ownership: 'OSS' }],
          findings: [
            { findingId: 'CVE-2022-1471', packageKey: 'org.yaml:snakeyaml', severity: 'CRITICAL', cwe: 'CWE-502', track: 'OPENVEX_NOT_AFFECTED', evidencePath: 'fake.openvex.json', cleared: false, ageDays: 10 },
            { findingId: 'CVE-2024-NPM', packageKey: 'lodash', severity: 'CRITICAL', track: 'MINOR_OR_PATCH_UPGRADE', cleared: false, ageDays: 10 }
          ]
        }
      });
      gLedger.upsertAppResult({
        runId: 'g1',
        snapshotDate: '2026-12-18',
        app: {
          applicationId: 'tier2-svc',
          appName: 'tier2-svc',
          gitRepoUrl: 'https://git/tier2-svc',
          tier: 2,
          findings: [
            { findingId: 'CVE-2024-T2', packageKey: 'org.yaml:snakeyaml', severity: 'CRITICAL', track: 'MINOR_OR_PATCH_UPGRADE', cleared: false, ageDays: 10 }
          ]
        }
      });

      const seed = seedSchedulerFromGraph(gLedger, [
        { repoUrl: 'https://git/core', appName: 'core', appEntry: { applicationId: 'core' } },
        { repoUrl: 'https://git/payments-api', appName: 'payments-api', appEntry: { applicationId: 'payments-api' } }
      ]);
      assert.equal(seed.seededEdgeCount, 0, 'Substring "core" must NOT falsely create DAG edge to "spring-core"');

      // simulateUpgradeImpact for Maven BOM must NOT claim to clear npm lodash!
      const sim = simulateUpgradeImpact(gLedger, { packageKey: 'org.springframework:spring-core', targetVersion: '6.2.0', snapshotDate: '2026-12-18' });
      const payImpact = sim.impactedApps.find((a) => a.applicationId === 'payments-api');
      assert.ok(payImpact);
      assert.ok(!payImpact.projectedCvesCleared.some((f) => f.packageKey === 'lodash'), 'Maven BOM simulation must NOT falsely claim to clear npm lodash');

      // persistReachabilitySubgraph links ONLY reachingEndpoints!
      persistReachabilitySubgraph(gLedger, {
        applicationId: 'payments-api',
        snapshotDate: '2026-12-18',
        repoMap: {
          endpoints: [
            { method: 'POST', path: '/api/yaml', file: 'src/YamlCtrl.java' },
            { method: 'GET', path: '/api/health', file: 'src/HealthCtrl.java' }
          ],
          files: []
        },
        cveRecords: [
          {
            cveId: 'CVE-2022-1471',
            packageKey: 'org.yaml:snakeyaml',
            reachability: 'REACHABLE',
            architecturalImpact: { reachingEndpoints: [{ endpoint: 'POST /api/yaml', file: 'src/YamlCtrl.java' }] }
          }
        ]
      });
      const reachedEps = gLedger.db
        .prepare(`SELECT ep.label FROM graph_edges_current e JOIN graph_nodes ep ON ep.node_id = e.src_id WHERE e.rel_type = 'ENDPOINT_REACHES'`)
        .all()
        .map((r) => r.label);
      assert.deepEqual(reachedEps, ['POST /api/yaml'], 'Must link ONLY actual reachingEndpoints, not /api/health');

      // ONT-C02 catches HighRiskRuntimeWeakness (CWE-502) suppressed via Track A OpenVEX without Layer-5 proof;
      // ONT-C04 applies Tier-1 7d SLA to Tier-1 (age 10d -> flagged) while Tier-2 (age 10d <= 14d -> NOT flagged)!
      const val = validateOntologyConstraints(gLedger.db, { snapshotDate: '2026-12-18', jurisdiction: 'HK-HKMA' });
      const c02 = val.constraints.find((c) => c.constraintId === 'ONT-C02');
      const c04 = val.constraints.find((c) => c.constraintId === 'ONT-C04');
      assert.equal(c02.passed, false, 'ONT-C02 must block Track A OpenVEX on CWE-502 without Layer-5 runtime proof');
      assert.ok(c04.violations.some((v) => v.app_id === 'payments-api'), 'Tier-1 app at 10d > 7d SLA must trigger ONT-C04');
      assert.ok(!c04.violations.some((v) => v.app_id === 'tier2-svc'), 'Tier-2 app at 10d <= 14d SLA must NOT falsely trigger Tier-1 7d SLA');

      // compileCertifiedOverlayToDb prunes removed overlay entries on recompile!
      compileCertifiedOverlayToDb(gLedger.db, {
        ontologyVersion: '1.0',
        region: 'HK',
        corporatePackagePrefixes: [{ prefix: 'com.hkbank.old:', ownerTeam: 'OldTeam' }],
        approvedReplacements: [{ deprecatedPkg: 'old-lib', approvedPkg: 'new-lib' }]
      });
      compileCertifiedOverlayToDb(gLedger.db, {
        ontologyVersion: '2.0',
        region: 'HK',
        corporatePackagePrefixes: [{ prefix: 'com.hkbank.new:', ownerTeam: 'NewTeam' }],
        approvedReplacements: []
      });
      const oldPrefix = gLedger.db.prepare(`SELECT 1 FROM graph_nodes WHERE node_id = 'corp-prefix:com.hkbank.old:'`).get();
      const oldAltDoc = gLedger.db.prepare(`SELECT 1 FROM knowledge_docs WHERE doc_type = 'APPROVED_ALT_LIB'`).get();
      assert.equal(oldPrefix, undefined, 'Removed corporate prefix must be pruned on overlay recompile');
      assert.equal(oldAltDoc, undefined, 'Removed approved replacement must be pruned from knowledge_docs on recompile');
    } finally {
      gLedger.close();
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
