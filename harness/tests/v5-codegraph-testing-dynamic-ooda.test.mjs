import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  buildCodeGraphSqlite,
  queryCodeGraphBySymbol,
  queryMethodParamContext
} from '../lib/code-graph-sqlite.mjs';
import {
  TESTING_PRINCIPLES,
  buildMethodParamTestRequirements,
  mapPrinciplesForTrack
} from '../lib/test-principles.mjs';
import {
  auditTestSuiteQuality,
  generateTestPlan,
  runAgenticTestSynthesis,
  runCallSiteMutationCheck,
  scaffoldTestCases
} from '../lib/test-generator.mjs';
import {
  DYNAMIC_PIVOTS,
  buildPassFeedbackPacket,
  runDynamicRemediationLoop,
  validateStrategyPivotDirective
} from '../lib/dynamic-remediation-loop.mjs';
import {
  AdaptiveConcurrencyController,
  executeDagWithAdaptiveConcurrency
} from '../lib/portfolio-scheduler.mjs';
import { openCyberLedger } from '../lib/ledger-store.mjs';
import { buildRepoMap } from '../lib/repo-map.mjs';
import { initSession, TRACKS } from '../lib/state-machine.mjs';
import {
  executeFossTool,
  filterToolsForRole,
  FOSS_TOOL_SCHEMAS,
  isProprietaryCoreAction
} from '../lib/tool-dispatcher.mjs';

function mkTmp(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function makeRichJavaRepo(dir) {
  fs.mkdirSync(path.join(dir, 'src/main/java/com/hkbank/treasury/dto'), { recursive: true });
  fs.mkdirSync(path.join(dir, 'src/main/java/com/hkbank/treasury/controller'), { recursive: true });
  fs.mkdirSync(path.join(dir, 'src/main/java/com/hkbank/treasury/service'), { recursive: true });
  fs.mkdirSync(path.join(dir, 'src/test/java/com/hkbank/treasury/service'), { recursive: true });

  fs.writeFileSync(
    path.join(dir, 'pom.xml'),
    `<project><modelVersion>4.0.0</modelVersion><groupId>com.hkbank</groupId><artifactId>treasury-rules</artifactId><version>1.0.0</version>
<dependencies>
  <dependency><groupId>org.yaml</groupId><artifactId>snakeyaml</artifactId><version>1.33</version></dependency>
</dependencies></project>\n`,
    'utf8'
  );

  fs.writeFileSync(
    path.join(dir, 'src/main/java/com/hkbank/treasury/dto/FeeScheduleRequest.java'),
    `package com.hkbank.treasury.dto;
import java.math.BigDecimal;
public record FeeScheduleRequest(String yamlPayload, String corridorCode, BigDecimal floorAmount) {}
`,
    'utf8'
  );

  fs.writeFileSync(
    path.join(dir, 'src/main/java/com/hkbank/treasury/controller/FeeScheduleController.java'),
    `package com.hkbank.treasury.controller;
import com.hkbank.treasury.dto.FeeScheduleRequest;
import com.hkbank.treasury.service.FeeScheduleParserService;
import org.springframework.web.bind.annotation.*;
@RestController
@RequestMapping("/api/v2/treasury/fees")
public class FeeScheduleController {
    private final FeeScheduleParserService parserService;
    public FeeScheduleController(FeeScheduleParserService parserService) {
        this.parserService = parserService;
    }
    @PostMapping("/import")
    public String importSchedule(@RequestBody FeeScheduleRequest req) {
        return parserService.parseScheduleYaml(req.yamlPayload(), req.corridorCode());
    }
}
`,
    'utf8'
  );

  fs.writeFileSync(
    path.join(dir, 'src/main/java/com/hkbank/treasury/service/FeeScheduleParserService.java'),
    `package com.hkbank.treasury.service;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.error.YAMLException;
import java.util.Map;
public class FeeScheduleParserService {
    private final FeeAuditRepository feeAuditRepository;
    public FeeScheduleParserService(FeeAuditRepository feeAuditRepository) {
        this.feeAuditRepository = feeAuditRepository;
    }
    public String parseScheduleYaml(String yamlPayload, String corridorCode) {
        if (yamlPayload == null || yamlPayload.isBlank()) {
            throw new IllegalArgumentException("Empty fee schedule YAML");
        }
        try {
            Yaml yaml = new Yaml();
            Map<String, Object> parsed = yaml.load(yamlPayload);
            if (parsed == null || !parsed.containsKey("tiers")) {
                throw new IllegalArgumentException("Missing tiers block");
            }
            return corridorCode + ":" + parsed.get("tiers");
        } catch (YAMLException ex) {
            throw new IllegalStateException("Malformed YAML schedule", ex);
        }
    }
}
`,
    'utf8'
  );

  fs.writeFileSync(
    path.join(dir, 'src/test/java/com/hkbank/treasury/service/FeeScheduleParserServiceTest.java'),
    `package com.hkbank.treasury.service;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import static org.junit.jupiter.api.Assertions.assertEquals;
class FeeScheduleParserServiceTest {
    @Test
    void existingSanityTest() {
        FeeAuditRepository repo = Mockito.mock(FeeAuditRepository.class);
        FeeScheduleParserService svc = new FeeScheduleParserService(repo);
        assertEquals("HK-SG:standard", svc.parseScheduleYaml("tiers: standard", "HK-SG"));
    }
}
`,
    'utf8'
  );
}

test('v5-1: Per-repo SQLite Code Knowledge Graph extracts library/method/parameter/DTO/DI/branch context across Java, JS/TS & Python', () => {
  const javaDir = mkTmp('foss-v5-java-');
  const pyDir = mkTmp('foss-v5-py-');
  const jsDir = mkTmp('foss-v5-js-');
  try {
    // 1. Java Spring Boot Repo — exact Endpoint -> Controller -> Service -> Yaml.<init> & Yaml.load(yamlPayload)
    makeRichJavaRepo(javaDir);
    const stats1 = buildCodeGraphSqlite(javaDir, { ecosystem: 'java-maven' });
    assert.ok(fs.existsSync(stats1.dbPath));
    assert.ok(stats1.libraryCallSitesTotal >= 2, 'Must extract both Yaml.<init> and Yaml.load call sites');
    assert.equal(stats1.filesAddedOrUpdated, 5);

    // Incremental SHA-256 no-op rebuild updates 0 files
    const stats2 = buildCodeGraphSqlite(javaDir, { ecosystem: 'java-maven' });
    assert.equal(stats2.filesAddedOrUpdated, 0);

    const t0 = performance.now();
    const ctx = queryMethodParamContext(javaDir, {
      packageKey: 'org.yaml:snakeyaml',
      importPrefixes: ['org.yaml.snakeyaml'],
      cveId: 'CVE-2022-1471',
      ecosystem: 'java-maven'
    });
    const elapsedMs = performance.now() - t0;
    assert.ok(elapsedMs < 150, `SQLite CTE query should be fast (was ${elapsedMs.toFixed(1)}ms)`);
    assert.ok(ctx.distinctLibraryMethods.includes('org.yaml.snakeyaml.Yaml.<init>'));
    assert.ok(ctx.distinctLibraryMethods.includes('org.yaml.snakeyaml.Yaml.load'));
    assert.ok(ctx.entryEndpoints.some((e) => e.includes('POST /api/v2/treasury/fees/import')));
    assert.ok(ctx.diCollaboratorsToMock.some((d) => d.fieldType === 'FeeAuditRepository' && d.fieldName === 'feeAuditRepository'));

    const loadSite = ctx.callSiteGraph.find((s) => s.invocation.libraryMethod === 'load');
    assert.ok(loadSite);
    assert.equal(loadSite.enclosingMethod.name, 'parseScheduleYaml');
    assert.equal(loadSite.enclosingMethod.params.length, 2);
    assert.equal(loadSite.invocation.args[0].inferredKind, 'param');
    assert.equal(loadSite.invocation.args[0].fromParam, 'yamlPayload');
    assert.ok(loadSite.invocation.caughtExceptions.includes('YAMLException'));
    assert.ok(loadSite.invocation.branchGuards.some((b) => b.includes('yamlPayload == null')));
    assert.ok(loadSite.entryChains.some((c) => c.includes('POST /api/v2/treasury/fees/import')));

    // Symbol lookup for dynamic build-failure localization
    const symHit = queryCodeGraphBySymbol(javaDir, { query: 'parseScheduleYaml', ecosystem: 'java-maven' });
    assert.ok(symHit.exactSymbols.some((s) => s.name === 'parseScheduleYaml'));

    // 2. Python Repo — alias import `import requests as req_lib`, keyword options `timeout=5, allow_redirects=False`
    fs.writeFileSync(
      path.join(pyDir, 'fx_client.py'),
      `import requests as req_lib
def fetch_fx_quote(corridor_id: str, retries: int = 2) -> dict:
    try:
        resp = req_lib.get(f"https://fx.internal/{corridor_id}", timeout=5, allow_redirects=False)
        if resp.status_code != 200:
            raise ValueError("Non-200 FX quote")
        return resp.json()
    except req_lib.RequestException as err:
        raise RuntimeError("FX gateway failed") from err
`,
      'utf8'
    );
    const pyCtx = queryMethodParamContext(pyDir, {
      packageKey: 'requests',
      importPrefixes: ['requests'],
      ecosystem: 'python-pip'
    });
    const pyGet = pyCtx.callSiteGraph.find((s) => s.invocation.libraryMethod === 'get');
    assert.ok(pyGet, 'Must resolve aliased Python import `req_lib.get(...)`');
    assert.deepEqual(pyGet.invocation.optionKeys, ['allow_redirects', 'timeout']);
    assert.ok(pyGet.invocation.caughtExceptions.some((e) => e.includes('RequestException')));

    // 3. JS/TS Repo — aliased named import `import { parse as parseMd } from 'marked'` + options object `{ mangle: false, headerIds: false }`
    fs.writeFileSync(
      path.join(jsDir, 'markdownService.js'),
      `import { parse as parseMd } from 'marked';
export function renderNotice(rawMarkdown) {
  if (!rawMarkdown) return '';
  return parseMd(rawMarkdown, { mangle: false, headerIds: false });
}
`,
      'utf8'
    );
    const jsCtx = queryMethodParamContext(jsDir, {
      packageKey: 'marked',
      importPrefixes: ['marked'],
      ecosystem: 'node-npm'
    });
    const jsCall = jsCtx.callSiteGraph.find((s) => s.invocation.libraryMethod === 'parse');
    assert.ok(jsCall, 'Must resolve aliased ESM import `parseMd(...)` -> marked.parse');
    assert.deepEqual(jsCall.invocation.optionKeys, ['headerIds', 'mangle']);
    assert.equal(jsCall.invocation.args[0].fromParam, 'rawMarkdown');
  } finally {
    fs.rmSync(javaDir, { recursive: true, force: true });
    fs.rmSync(pyDir, { recursive: true, force: true });
    fs.rmSync(jsDir, { recursive: true, force: true });
  }
});

test('v5-2: Structured SQLite analysis persistence, Ontology v2.0 (ONT-C07..ONT-C10), FTS5 & 5 pre-aggregated v_agent_* semantic views', () => {
  const dir = mkTmp('foss-v5-ledger-');
  try {
    const ledger = openCyberLedger(dir);
    try {
      const schema = ledger.queryOntologySchema();
      assert.equal(schema.coreVersion, '2.0.0');
      assert.ok(schema.classes.some((c) => c.classId === 'LibraryCallSite'));
      assert.ok(schema.classes.some((c) => c.classId === 'TestContractEvidence'));
      assert.ok(schema.classes.some((c) => c.classId === 'StrategyPivot'));
      assert.ok(schema.relations.some((r) => r.relType === 'KILLS_MUTANT_AT'));

      const run = ledger.recordAnalysisRun({
        snapshotDate: '2026-12-18',
        applicationId: 'hk-treasury-rules',
        commitSha: 'abc1234',
        ecosystem: 'java-maven',
        codeGraphSha256: 'deadbeef'
      });

      const csRes = ledger.recordAnalysisCallSites({
        analysisId: run.analysisId,
        applicationId: 'hk-treasury-rules',
        cveId: 'CVE-2022-1471',
        packageKey: 'org.yaml:snakeyaml',
        snapshotDate: '2026-12-18',
        callSiteGraph: [
          {
            file: 'src/main/java/com/hkbank/treasury/service/FeeScheduleParserService.java',
            line: 15,
            endLine: 15,
            enclosingMethod: { fqcn: 'com.hkbank.treasury.service.FeeScheduleParserService.parseScheduleYaml', signature: 'String parseScheduleYaml(String yamlPayload, String corridorCode)' },
            invocation: {
              libraryClass: 'org.yaml.snakeyaml.Yaml',
              libraryMethod: 'load',
              argArity: 1,
              args: [{ pos: 0, expr: 'yamlPayload', inferredKind: 'param' }],
              optionKeys: [],
              optionKeysHash: 'default',
              caughtExceptions: ['YAMLException'],
              branchGuards: ['yamlPayload == null'],
              riskFlags: ['RECEIVES_METHOD_PARAMETER', 'HIGH_SIGNAL_SINK_METHOD'],
              exactCallText: 'yaml.load(yamlPayload)'
            },
            entryChains: ['POST /api/v2/treasury/fees/import :: parseScheduleYaml']
          }
        ]
      });
      assert.equal(csRes.recordedCount, 1);

      ledger.recordReachabilityDossier({
        analysisId: run.analysisId,
        applicationId: 'hk-treasury-rules',
        cveId: 'CVE-2022-1471',
        packageKey: 'org.yaml:snakeyaml',
        dossier: {
          status: 'REACHABLE',
          verdictLevel: 'LAYER2_CALL_GRAPH',
          confidence: 0.95,
          layer35SemanticVerdict: 'CONFIRMED_EXPLOITABLE',
          layer35AttackPath: { entryPoint: 'POST /api/v2/treasury/fees/import', sinkCall: 'yaml.load(yamlPayload)' }
        }
      });

      // Record compliant Track D blueprint + Track E unverified blueprint (to trigger ONT-C09!)
      ledger.recordImpactBlueprint({
        analysisId: run.analysisId,
        applicationId: 'hk-treasury-rules',
        cveId: 'CVE-2022-1471',
        blueprint: {
          track: TRACKS.MAJOR_UPGRADE_DEEP_DIVE,
          structuralBlastScore: 18,
          blastRiskTier: 'HIGH',
          breakingApiDeltas: ['new Yaml(new SafeConstructor(new LoaderOptions())) required in 2.x']
        }
      });
      ledger.recordImpactBlueprint({
        analysisId: run.analysisId,
        applicationId: 'hk-treasury-rules',
        cveId: 'CVE-2015-5262',
        blueprint: {
          track: TRACKS.NO_FIX_REMEDIATION_PLAN,
          structuralBlastScore: 10,
          blastRiskTier: 'MEDIUM',
          goldenReplacementPkg: 'org.apache.httpcomponents:stale-confluence-hint',
          nexusVerified: false
        }
      });

      // Record 1 compliant test contract + 1 failed mutant contract (triggers ONT-C08!) + 2 repeated-signature passes (triggers ONT-C10!)
      ledger.recordTestContract({
        analysisId: run.analysisId,
        applicationId: 'hk-treasury-rules',
        cveId: 'CVE-2022-1471',
        siteId: csRes.siteIds[0],
        contract: {
          principlesApplied: ['P1', 'P2', 'P3', 'P4', 'P10', 'P12'],
          dimension: 'BOUNDARY_HAPPY_PATH',
          synthesizedTestFile: 'src/test/java/com/hkbank/treasury/service/FeeScheduleSnakeYamlTest.java',
          baselineExecPassed: true,
          gr010v2Passed: true,
          mutantCheckStatus: 'PASSED',
          mutantsInjected: 2,
          mutantsKilled: 2,
          confidenceScore: 100
        }
      });
      ledger.recordTestContract({
        analysisId: run.analysisId,
        applicationId: 'hk-treasury-rules',
        cveId: 'CVE-2015-5262',
        siteId: null,
        contract: {
          dimension: 'WIRE_CONTRACT_SEAM',
          synthesizedTestFile: 'src/test/java/BadGenericTest.java',
          gr010v2Passed: false,
          mutantCheckStatus: 'FAILED',
          mutantsInjected: 1,
          mutantsKilled: 0
        }
      });

      ledger.recordRemediationPass({
        analysisId: run.analysisId,
        applicationId: 'hk-treasury-rules',
        passNumber: 1,
        activeCves: ['CVE-2022-1471'],
        strategyState: 'QUICK_WIN_BATCH',
        actionTaken: 'INITIAL_BUILD',
        buildStatus: 'BUILD_FAILED',
        errorArchetype: 'COMPANION_VERSION_SKEW',
        errorSignatureId: 'errsig-same-001',
        pivotDirective: 'PIVOT_COMPANION_ALIGNMENT'
      });
      ledger.recordRemediationPass({
        analysisId: run.analysisId,
        applicationId: 'hk-treasury-rules',
        passNumber: 2,
        activeCves: ['CVE-2022-1471'],
        strategyState: 'COMPANION_ALIGN',
        actionTaken: 'RETRY_SAME',
        buildStatus: 'BUILD_FAILED',
        errorArchetype: 'COMPANION_VERSION_SKEW',
        errorSignatureId: 'errsig-same-001',
        pivotDirective: 'PIVOT_COMPANION_ALIGNMENT',
        reverted: true
      });

      ledger.upsertAnalysisMetadata({
        entityType: 'analysis_run',
        entityId: run.analysisId,
        metaKey: 'parser_engine',
        text: 'zero-dep-structural-ast-v2',
        source: 'CODE_GRAPH'
      });

      // Validate Ontology v2.0 constraints ONT-C07..ONT-C10!
      const val = ledger.validateOntology({ snapshotDate: '2026-12-18' });
      const byId = Object.fromEntries(val.constraints.map((c) => [c.constraintId, c]));
      assert.equal(byId['ONT-C07'].passed, false, 'ONT-C07 must catch failed GR-010v2 contract');
      assert.equal(byId['ONT-C08'].passed, false, 'ONT-C08 must catch 0-killed mutant contract');
      assert.equal(byId['ONT-C09'].passed, false, 'ONT-C09 must catch unverified Track E Confluence hint');
      assert.equal(byId['ONT-C10'].passed, false, 'ONT-C10 must flag repeated error signature thrash loop');

      // Query all 5 pre-aggregated SQLite semantic views (< 15ms each)
      const tStart = performance.now();
      const archCtx = ledger.getAgentSemanticContext({ role: 'architect', applicationId: 'hk-treasury-rules', cveId: 'CVE-2022-1471' });
      const testCtx = ledger.getAgentSemanticContext({ role: 'test-architect', applicationId: 'hk-treasury-rules', cveId: 'CVE-2022-1471' });
      const remCtx = ledger.getAgentSemanticContext({ role: 'remediator', applicationId: 'hk-treasury-rules' });
      const revCtx = ledger.getAgentSemanticContext({ role: 'reviewer', applicationId: 'hk-treasury-rules' });
      const orgExp = ledger.getOrgLibraryMethodExposure({ packageKey: 'snakeyaml' });
      const ftsHit = ledger.searchAnalysisFts({ query: 'parseScheduleYaml' });
      const totalMs = performance.now() - tStart;

      assert.ok(totalMs < 80, `All 6 SQLite semantic view + FTS queries should complete quickly (was ${totalMs.toFixed(1)}ms)`);
      assert.equal(archCtx.source, 'v_agent_architect_context');
      assert.equal(archCtx.rows[0].blast_risk_tier, 'HIGH');
      assert.match(archCtx.rows[0].distinct_library_methods, /Yaml\.load/);
      assert.equal(testCtx.source, 'v_agent_test_architect_context');
      assert.equal(testCtx.rows[0].library_method, 'load');
      assert.equal(remCtx.rows.length, 2);
      assert.equal(revCtx.rows[0].total_passes, 2);
      assert.equal(revCtx.rows[0].mutants_killed_total, 2);
      assert.equal(orgExp.rows[0].impacted_apps_count, 1);
      assert.ok(ftsHit.matches.length >= 1);
    } finally {
      ledger.close();
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('v5-3: 12 Testing Principles, Zero-Generic Scaffold block, GR-010v2 traceability & P12 Call-Site Mutant Kill sandbox', async () => {
  const repo = mkTmp('foss-v5-testgen-');
  try {
    makeRichJavaRepo(repo);
    initSession(repo, { ecosystem: 'java-maven' });
    assert.equal(TESTING_PRINCIPLES.length, 12);
    const trackDPlan = mapPrinciplesForTrack({ track: TRACKS.MAJOR_UPGRADE_DEEP_DIVE, hasProtocolIo: false });
    assert.equal(trackDPlan.requiresMutationCheck, true);
    assert.ok(trackDPlan.principles.includes('P3') && trackDPlan.principles.includes('P12'));

    const repoMap = buildRepoMap(repo, { ecosystem: 'java-maven' });
    const finding = {
      cveId: 'CVE-2022-1471',
      packageKey: 'org.yaml:snakeyaml',
      installedVersion: '1.33',
      targetVersion: '2.2',
      severity: 'CRITICAL',
      kev: true,
      importPrefixes: ['org.yaml.snakeyaml'],
      vulnerableSymbols: ['Yaml\\s*\\(', '\\.load\\s*\\('],
      breakingChanges: ['new Yaml(new SafeConstructor(new LoaderOptions())) required in 2.x']
    };
    const plan = generateTestPlan({ repoDir: repo, repoMap, ecosystem: 'java-maven', track: TRACKS.MAJOR_UPGRADE_DEEP_DIVE, finding });
    assert.ok(fs.existsSync(plan.synthesisBriefMdPath), 'Must emit repo-specific TEST_SYNTHESIS_BRIEF.md');
    assert.ok(plan.methodParamContext.distinctLibraryMethods.includes('org.yaml.snakeyaml.Yaml.load'));
    assert.ok(plan.testingPrinciplesBrief.requirements.some((r) => r.enclosingMethodFqcn?.includes('parseScheduleYaml')));

    // Option A: forbidGenericInTestDir blocks writing generic scaffolds into src/test!
    const blocked = scaffoldTestCases({
      repoDir: repo,
      repoMap,
      ecosystem: 'java-maven',
      plan,
      writeToTestDir: true,
      forbidGenericInTestDir: true
    });
    assert.equal(blocked.blockedGenericScaffold, true);
    assert.equal(blocked.writtenFiles.length, 0);

    // GR-010v2 catches generic boilerplate + hardcoded demo route `/rates/` + missing method traceability
    const badRel = 'src/test/java/com/hkbank/treasury/GenericBadTest.java';
    fs.writeFileSync(
      path.join(repo, badRel),
      `package com.hkbank.treasury;
import org.junit.jupiter.api.Test;
class GenericBadTest {
    @Test void check() { String p = "/rates/USD"; String m = "fetchRawRateQuote"; }
}
`,
      'utf8'
    );
    const badAudit = auditTestSuiteQuality({ repoDir: repo, plan, testFiles: [badRel], strictMethodTraceability: true });
    assert.equal(badAudit.passed, false);
    assert.ok(badAudit.violations.some((v) => v.code === 'GENERIC_BOILERPLATE_PATTERN'));
    assert.ok(badAudit.violations.some((v) => v.code === 'MISSING_METHOD_PARAM_TRACEABILITY'));
    fs.unlinkSync(path.join(repo, badRel));

    // P12 Call-Site Mutation Sensitivity Check: weak probe survives (FAILED), real sensitive probe kills mutant (PASSED) & restores original file!
    const svcPath = path.join(repo, 'src/main/java/com/hkbank/treasury/service/FeeScheduleParserService.java');
    const origBytes = fs.readFileSync(svcPath, 'utf8');

    const weakMut = await runCallSiteMutationCheck({
      repoDir: repo,
      methodParamContext: plan.methodParamContext,
      testProbe: async () => ({ passed: true }), // Weak tests ignore call-site fault -> mutant survives!
      maxMutants: 2
    });
    assert.equal(weakMut.status, 'FAILED');
    assert.equal(weakMut.mutantsKilled, 0);
    assert.equal(fs.readFileSync(svcPath, 'utf8'), origBytes, 'Original file bytes MUST be restored after failed mutant check');

    const strongMut = await runCallSiteMutationCheck({
      repoDir: repo,
      methodParamContext: plan.methodParamContext,
      testProbe: async ({ file }) => {
        const txt = fs.readFileSync(path.join(repo, file), 'utf8');
        // Real test fails whenever __FOSS_MUTANT__ is injected into FeeScheduleParserService!
        return { passed: !txt.includes('__FOSS_MUTANT__') };
      },
      maxMutants: 2
    });
    assert.equal(strongMut.status, 'PASSED');
    assert.ok(strongMut.mutantsKilled >= 1);
    assert.equal(fs.readFileSync(svcPath, 'utf8'), origBytes, 'Original file bytes MUST be restored after passing mutant check');

    // Closed-loop runAgenticTestSynthesis rejects attempt 1 (mutant survived) and passes attempt 2 (mutant killed + sealed)!
    let attemptSeen = 0;
    const synth = await runAgenticTestSynthesis({
      repoDir: repo,
      repoMap,
      ecosystem: 'java-maven',
      track: TRACKS.MAJOR_UPGRADE_DEEP_DIVE,
      finding,
      plan,
      strictMethodTraceability: true,
      enableMutationCheck: true,
      sealOnPass: true,
      synthesizerCallback: async () => {
        attemptSeen += 1;
        return {
          files: [
            {
              path: 'src/test/java/com/hkbank/treasury/service/FeeScheduleSnakeYamlConfidenceTest.java',
              content: `package com.hkbank.treasury.service;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.springframework.boot.test.context.SpringBootTest;
import static org.junit.jupiter.api.Assertions.*;
@SpringBootTest
class FeeScheduleSnakeYamlConfidenceTest {
    private static final String CVE = "CVE-2022-1471";
    @Test void parseScheduleYaml_locksNominalAndMalformedContracts() {
        FeeAuditRepository repo = Mockito.mock(FeeAuditRepository.class);
        FeeScheduleParserService svc = new FeeScheduleParserService(repo);
        assertEquals("HK-SG:tier1", svc.parseScheduleYaml("tiers: tier1", "HK-SG"));
        assertThrows(IllegalArgumentException.class, () -> svc.parseScheduleYaml("", "HK-SG"));
        if (Boolean.parseBoolean(System.getProperty("foss.verify.exploits", "false"))) {
            assertThrows(Exception.class, () -> svc.parseScheduleYaml("!!javax.script.ScriptEngineManager []", "HK-SG"));
        }
    }
}
`
            }
          ]
        };
      },
      baselineTestProbe: async ({ mutantId } = {}) => {
        if (!mutantId) return { passed: true };
        // Attempt 1 simulates weak tests (mutant survives); Attempt 2 kills mutant!
        return { passed: attemptSeen === 1 };
      }
    });
    assert.equal(synth.synthesized, true, `Expected synthesized=true; trace=${JSON.stringify(synth.trace)}`);
    assert.equal(synth.attempts, 2);
    assert.equal(synth.mutationCheck.status, 'PASSED');
    assert.equal(synth.sealed, true);
    assert.equal(synth.trace[0].stage, 'MUTATION_SENSITIVITY_FAILED');
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test('v5-4: Runtime feedback-aware dynamic OODA loop pivots on Pass k failures, enforces Policy Fence, splits batches & halts thrash loops', async () => {
  const repo = mkTmp('foss-v5-ooda-');
  const ledgerDir = mkTmp('foss-v5-ooda-db-');
  try {
    makeRichJavaRepo(repo);
    const ledger = openCyberLedger(ledgerDir);
    try {
      // 4A: Policy Fence blocks unsafe directives (skipTests, silent major jump, quarantined version)
      const pkt = buildPassFeedbackPacket({
        repoDir: repo,
        appName: 'treasury-rules',
        ecosystem: 'java-maven',
        passNumber: 1,
        buildError: 'NoSuchMethodError: com.fasterxml.jackson.core.JsonFactory.isEnabled() in parseScheduleYaml',
        verifiedCandidateMenu: {
          'com.fasterxml.jackson.core:jackson-databind': {
            installedVersion: '2.15.0',
            minFixFloor: '2.15.2',
            sameMajorCandidateLadder: ['2.15.4', '2.15.3'],
            availableVersions: ['2.15.4', '2.15.3', '3.0.0'],
            quarantinedVersions: ['2.15.2']
          }
        }
      });
      assert.equal(pkt.errorArchetype, 'COMPANION_VERSION_SKEW');
      assert.ok(pkt.codeGraphMatches.length >= 1, 'PassFeedbackPacket must link failing symbol to code-graph.sqlite!');

      const unsafe1 = validateStrategyPivotDirective({
        directive: { pivot: DYNAMIC_PIVOTS.PIVOT_COMPANION_ALIGNMENT, skipTests: true },
        packet: pkt
      });
      assert.equal(unsafe1.valid, false);
      assert.ok(unsafe1.violations.some((v) => /HARD SECURITY INVARIANT/.test(v)));

      const silentMajor = validateStrategyPivotDirective({
        directive: {
          pivot: DYNAMIC_PIVOTS.PIVOT_COMPANION_ALIGNMENT,
          changes: [{ packageKey: 'com.fasterxml.jackson.core:jackson-databind', targetVersion: '3.0.0' }]
        },
        packet: pkt
      });
      assert.equal(silentMajor.valid, false);
      assert.ok(silentMajor.violations.some((v) => /GR-007 SILENT_MAJOR_JUMP/.test(v)));

      // 4B: Live OODA run — Pass 1 fails with companion skew -> Architect pivots to PIVOT_COMPANION_ALIGNMENT -> Pass 3 builds green & records SQLite passes!
      const appliedVersions = {};
      const fakeAdapter = {
        remediate: async (_dir, { packageKey, targetVersion }) => {
          appliedVersions[packageKey] = targetVersion;
          return { applied: true };
        }
      };

      let archTurn = 0;
      const res = await runDynamicRemediationLoop({
        repoDir: repo,
        applicationId: 'hk-treasury-rules',
        appName: 'treasury-rules',
        ecosystem: 'java-maven',
        adapter: fakeAdapter,
        ledger,
        activeCves: [
          { cveId: 'CVE-2024-99001', packageKey: 'org.springframework.cloud:spring-cloud-openfeign-core', installedVersion: '4.1.0', targetVersion: '4.1.4' }
        ],
        nexusVersionMap: {
          'org.springframework.cloud:spring-cloud-openfeign-core': { availableVersions: ['4.1.4', '4.1.3'] },
          'io.github.openfeign:feign-core': { availableVersions: ['13.3.1', '13.2.1'] }
        },
        initialBuildResult: {
          passed: false,
          exitCode: 1,
          error: 'java.lang.NoSuchMethodError: io.github.openfeign:feign-core:13.1.0 incompatible with spring-cloud-openfeign-core:4.1.4'
        },
        buildProbe: async () => {
          // Passes ONLY once cross-group companion feign-core is aligned to 13.3.1!
          const ok = appliedVersions['io.github.openfeign:feign-core'] === '13.3.1';
          return ok
            ? { passed: true, exitCode: 0, output: 'BUILD SUCCESS' }
            : { passed: false, exitCode: 1, error: 'java.lang.NoSuchMethodError: io.github.openfeign:feign-core:13.1.0 incompatible with spring-cloud-openfeign-core:4.1.4' };
        },
        architectCallback: async (feedbackPacket) => {
          archTurn += 1;
          if (archTurn === 1) {
            // Turn 1 tests Policy Fence rejection (tries skipTests)
            return { pivot: DYNAMIC_PIVOTS.PIVOT_COMPANION_ALIGNMENT, skipTests: true };
          }
          // Turn 2 inspects live-expanded Nexus menu for feign-core and aligns it!
          assert.ok(feedbackPacket.verifiedCandidateMenu['io.github.openfeign:feign-core']);
          return {
            pivot: DYNAMIC_PIVOTS.PIVOT_COMPANION_ALIGNMENT,
            changes: [{ packageKey: 'io.github.openfeign:feign-core', targetVersion: '13.3.1' }],
            rationale: 'Align cross-group companion feign-core to 13.3.1 matching spring-cloud-openfeign-core'
          };
        }
      });

      assert.equal(res.recovered, true);
      assert.equal(res.buildStatus, 'BUILD_PASSED_AFTER_DYNAMIC_PIVOT');
      const hist = ledger.getRemediationPassHistory({ applicationId: 'hk-treasury-rules' });
      assert.ok(hist.count >= 3, 'Every OODA pass (initial failure, fenced reject, dynamic pivot green) must persist in SQLite');

      // 4C: Dynamic PIVOT_ESCALATE_TRACK (C -> D) invokes @foss-test-architect mid-loop!
      let midLoopTestSynthCalled = false;
      const escRes = await runDynamicRemediationLoop({
        repoDir: repo,
        applicationId: 'hk-treasury-escalate',
        appName: 'treasury-escalate',
        ecosystem: 'java-maven',
        adapter: fakeAdapter,
        ledger,
        activeCves: [{ cveId: 'CVE-2022-1471', packageKey: 'org.yaml:snakeyaml', installedVersion: '1.33', targetVersion: '1.34' }],
        nexusVersionMap: { 'org.yaml:snakeyaml': { availableVersions: ['1.34', '2.2'] } },
        initialBuildResult: { passed: false, exitCode: 1, error: 'COMPILATION ERROR: cannot find symbol method load(String) in FeeScheduleParserService' },
        buildProbe: async ({ action }) => ({ passed: action === DYNAMIC_PIVOTS.PIVOT_ESCALATE_TRACK, exitCode: action === DYNAMIC_PIVOTS.PIVOT_ESCALATE_TRACK ? 0 : 1, error: 'COMPILATION ERROR: cannot find symbol' }),
        testSynthesizerCallback: async ({ methodParamContext, newTrack }) => {
          midLoopTestSynthCalled = true;
          assert.equal(newTrack, TRACKS.MAJOR_UPGRADE_DEEP_DIVE);
          assert.ok(methodParamContext.distinctLibraryMethods.includes('org.yaml.snakeyaml.Yaml.load'));
          return { synthesized: true };
        },
        architectCallback: async () => ({
          pivot: DYNAMIC_PIVOTS.PIVOT_ESCALATE_TRACK,
          cveId: 'CVE-2022-1471',
          changes: [{ cveId: 'CVE-2022-1471', packageKey: 'org.yaml:snakeyaml', targetVersion: '2.2' }],
          rationale: 'API incompatibility detected at compile time -> promote to Track D with method/param test synthesis'
        })
      });
      assert.equal(midLoopTestSynthCalled, true);
      assert.equal(escRes.escalatedTrackDCves.length, 1);
      assert.equal(escRes.recovered, true);

      // 4D: ONT-C10 Anti-Thrash Circuit Breaker stops repeated identical error signatures automatically!
      let thrashCalls = 0;
      const thrashRes = await runDynamicRemediationLoop({
        repoDir: repo,
        applicationId: 'hk-treasury-thrash',
        appName: 'treasury-thrash',
        ecosystem: 'java-maven',
        adapter: fakeAdapter,
        ledger,
        maxPasses: 6,
        activeCves: [{ cveId: 'CVE-2023-9999', packageKey: 'com.foo:bar', installedVersion: '1.0.0', targetVersion: '1.0.1' }],
        nexusVersionMap: { 'com.foo:bar': { availableVersions: ['1.0.1'] } },
        initialBuildResult: { passed: false, exitCode: 1, error: 'COMPILATION ERROR: persistent identical symbol error' },
        buildProbe: async () => ({ passed: false, exitCode: 1, error: 'COMPILATION ERROR: persistent identical symbol error' }),
        architectCallback: async () => {
          thrashCalls += 1;
          return { pivot: DYNAMIC_PIVOTS.PIVOT_COMPANION_ALIGNMENT, changes: [], rationale: 'no-op retry' };
        }
      });
      assert.equal(thrashRes.recovered, false);
      assert.ok(thrashCalls <= 2, `Anti-thrash circuit breaker must halt before wasting budget (calls=${thrashCalls})`);
    } finally {
      ledger.close();
    }
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
    fs.rmSync(ledgerDir, { recursive: true, force: true });
  }
});

test('v5-5: Live Portfolio DAG mutates downstream consumer strategy on upstream pivot + @foss-remediation-architect role & IP boundary', async () => {
  // 5A: Live Portfolio DAG Mutation when Wave 0 Parent BOM fails build mid-run!
  const apps = [
    { repoUrl: 'https://git/corp-bom', appName: 'corp-bom', ecosystem: 'java-maven', waveIndex: 0, isParentOrBomRepo: true, produces: ['com.hkbank:corp-bom'], downstreamCount: 1 },
    { repoUrl: 'https://git/consumer-app', appName: 'consumer-app', ecosystem: 'java-maven', waveIndex: 1, downstreamCount: 0 }
  ];
  const executionPlan = {
    strategy: 'ADAPTIVE_DAG_WAVES',
    edges: [{ upstreamRepoUrl: 'https://git/corp-bom', downstreamRepoUrl: 'https://git/consumer-app', artifactKey: 'com.hkbank:corp-bom' }],
    brokenCycleEdges: [],
    waves: [
      { waveIndex: 0, label: 'Wave 0', recommendedConcurrency: 2, repos: [apps[0]] },
      { waveIndex: 1, label: 'Wave 1', recommendedConcurrency: 2, repos: [apps[1]] }
    ]
  };
  const itemsByRepoUrl = new Map(apps.map((a) => [a.repoUrl, { ...a, rows: [] }]));
  const controller = new AdaptiveConcurrencyController({
    maxConcurrency: 2,
    systemProbe: () => ({ cpuCount: 8, totalMemMb: 32768, freeMemMb: 28000, loadAvg1m: 1 })
  });

  let consumerSawMutatedStrategy = null;
  const dagOut = await executeDagWithAdaptiveConcurrency({
    executionPlan,
    itemsByRepoUrl,
    controller,
    enableWatchdog: false,
    workerFn: async ({ job, upstreamOutcomes }) => {
      if (job.appName === 'corp-bom') {
        return {
          repoUrl: job.repoUrl,
          appName: job.appName,
          status: 'COMPLETED',
          buildStatus: 'BUILD_FAILED',
          buildVerified: false,
          cves: []
        };
      }
      const up = upstreamOutcomes['com.hkbank:corp-bom'];
      consumerSawMutatedStrategy = up?.downstreamStrategy;
      assert.equal(up?.upstreamRuntimePivoted, true);
      assert.equal(up?.status, 'BLOCKED_UPSTREAM_BUILD_FAILED');
      return { repoUrl: job.repoUrl, appName: job.appName, status: 'COMPLETED', buildStatus: 'BUILD_PASSED', cves: [] };
    }
  });
  assert.equal(consumerSawMutatedStrategy, 'TACTICAL_COHESIVE_FAMILY_OVERRIDE');
  assert.equal(dagOut.dagMutations.length, 1);

  // 5B: @foss-remediation-architect prompt exists, is strictly read-only, and FOSS_MCP_ROLE=architect + thin-skill IP fence work!
  const archPath = path.resolve('.opencode/agents/foss-remediation-architect.md');
  assert.ok(fs.existsSync(archPath));
  const archMd = fs.readFileSync(archPath, 'utf8');
  assert.match(archMd, /edit:\s*deny/);
  assert.match(archMd, /write:\s*deny/);
  assert.match(archMd, /PIVOT_COMPANION_ALIGNMENT/);

  const archTools = filterToolsForRole(FOSS_TOOL_SCHEMAS, 'architect').map((t) => t.name);
  assert.ok(archTools.includes('foss_repo_map') && archTools.includes('foss_query') && archTools.includes('foss_impact'));
  assert.equal(archTools.includes('foss_audit'), false, 'Read-only architect must not receive mutation/checkpoint tools');

  // Proprietary v5 query actions MUST be blocked under thin-skill exposure!
  for (const act of ['agent-context', 'method-exposure', 'analysis-search', 'pass-history']) {
    assert.equal(isProprietaryCoreAction('foss_query', act), true);
  }
  const thinTools = filterToolsForRole(FOSS_TOOL_SCHEMAS, 'thin-reader', { exposure: 'thin-skill' });
  const thinQueryEnum = thinTools.find((t) => t.name === 'foss_query')?.inputSchema?.properties?.action?.enum || [];
  assert.equal(thinQueryEnum.includes('agent-context'), false);
  assert.equal(thinQueryEnum.includes('method-exposure'), false);

  // End-to-end MCP tool call: foss_repo_map method-param-context
  const tmpRepo = mkTmp('foss-v5-mcp-');
  try {
    makeRichJavaRepo(tmpRepo);
    const mcpRes = await executeFossTool(
      'foss_repo_map',
      { action: 'method-param-context', targetDir: tmpRepo, cveId: 'CVE-2022-1471', packageKey: 'org.yaml:snakeyaml' },
      tmpRepo
    );
    assert.ok(mcpRes.distinctLibraryMethods.includes('org.yaml.snakeyaml.Yaml.load'));
  } finally {
    fs.rmSync(tmpRepo, { recursive: true, force: true });
  }
});
