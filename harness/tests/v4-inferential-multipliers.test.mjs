import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import {
  GOLDEN_DIFF_CLASSES,
  captureGoldenMaster,
  triageGoldenMasterDiff,
  verifyGoldenMasterDiffTriage
} from '../lib/golden-master.mjs';
import {
  buildTrackEBlueprintPacket,
  generateNoFixProposal,
  synthesizeTrackEReplacementBlueprint,
  verifyTrackEBlueprint
} from '../lib/impact-analyzer.mjs';
import { openCyberLedger } from '../lib/ledger-store.mjs';
import {
  resolveGoldenApprovedReplacement,
  verifyReplacementLibraryAgainstNexus
} from '../lib/nexus-registry.mjs';
import { runSingleRepoDeterministicPipeline } from '../lib/portfolio-orchestrator.mjs';
import { buildRepoMap } from '../lib/repo-map.mjs';
import {
  SEMANTIC_VERDICTS,
  runSemanticReachabilityTriage,
  shouldRunSemanticReachability,
  verifySemanticExploitabilityDossier
} from '../lib/semantic-reachability.mjs';
import { initSession, registerCve, TRACKS } from '../lib/state-machine.mjs';
import {
  extractExistingTestExemplar,
  generateTestPlan,
  runAgenticTestSynthesis,
  shouldSynthesizeTests
} from '../lib/test-generator.mjs';
import { executeFossTool } from '../lib/tool-dispatcher.mjs';

function mkTmp(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function makeBankingJavaRepo(dir) {
  fs.mkdirSync(path.join(dir, 'src/main/java/com/hkbank/fx'), { recursive: true });
  fs.mkdirSync(path.join(dir, 'src/test/java/com/hkbank/fx'), { recursive: true });
  fs.writeFileSync(
    path.join(dir, 'pom.xml'),
    `<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.hkbank</groupId>
  <artifactId>hk-fx-gateway</artifactId>
  <version>1.0.0</version>
  <dependencies>
    <dependency>
      <groupId>org.yaml</groupId>
      <artifactId>snakeyaml</artifactId>
      <version>1.33</version>
    </dependency>
    <dependency>
      <groupId>commons-httpclient</groupId>
      <artifactId>commons-httpclient</artifactId>
      <version>3.1</version>
    </dependency>
    <dependency>
      <groupId>org.apache.commons</groupId>
      <artifactId>commons-text</artifactId>
      <version>1.9</version>
    </dependency>
  </dependencies>
</project>
`,
    'utf8'
  );

  fs.writeFileSync(
    path.join(dir, 'src/main/java/com/hkbank/fx/FxPricingController.java'),
    `package com.hkbank.fx;
import org.springframework.web.bind.annotation.*;
@RestController
@RequestMapping("/api/v2/fx")
public class FxPricingController {
    private final FxRuleLoader loader;
    public FxPricingController(FxRuleLoader loader) { this.loader = loader; }
    @PostMapping("/rules/evaluate")
    public String evaluate(@RequestBody String yamlPayload) {
        return loader.parseRule(yamlPayload);
    }
}
`,
    'utf8'
  );

  fs.writeFileSync(
    path.join(dir, 'src/main/java/com/hkbank/fx/FxRuleLoader.java'),
    `package com.hkbank.fx;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.Constructor;
public class FxRuleLoader {
    public String parseRule(String rawYaml) {
        Yaml yaml = new Yaml(new Constructor(Object.class));
        return String.valueOf(yaml.load(rawYaml));
    }
}
`,
    'utf8'
  );

  fs.writeFileSync(
    path.join(dir, 'src/main/java/com/hkbank/fx/LegacyRateGateway.java'),
    `package com.hkbank.fx;
import org.apache.commons.httpclient.HttpClient;
import org.apache.commons.httpclient.methods.GetMethod;
import javax.net.ssl.SSLContext;
public class LegacyRateGateway {
    private final String baseUrl;
    public LegacyRateGateway(String baseUrl) { this.baseUrl = baseUrl; }
    public String fetchQuote(String pair) throws Exception {
        HttpClient client = new HttpClient();
        client.getHttpConnectionManager().getParams().setSoTimeout(3000);
        GetMethod get = new GetMethod(baseUrl + "/rates/" + pair);
        get.setFollowRedirects(true);
        client.executeMethod(get);
        return get.getResponseBodyAsString();
    }
}
`,
    'utf8'
  );

  fs.writeFileSync(
    path.join(dir, 'src/main/java/com/hkbank/fx/SafeFormatter.java'),
    `package com.hkbank.fx;
import org.apache.commons.text.WordUtils;
public class SafeFormatter {
    public String formatTitle(String label) {
        return WordUtils.capitalizeFully(label);
    }
}
`,
    'utf8'
  );

  // Repo's own idiomatic existing test exemplar
  fs.writeFileSync(
    path.join(dir, 'src/test/java/com/hkbank/fx/FxGatewayExistingTest.java'),
    `package com.hkbank.fx;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import static org.junit.jupiter.api.Assertions.assertEquals;
@SpringBootTest
class FxGatewayExistingTest {
    @MockBean private ExternalAuditSink auditSink;
    @Test void formatsTitleCleanly() {
        assertEquals("Hong Kong", new SafeFormatter().formatTitle("hong kong"));
    }
}
`,
    'utf8'
  );
}

test('im-1: Context-backed test synthesis extracts repo exemplar, builds test-synthesis-context.json, and selectively skips 0-token tracks', () => {
  const repo = mkTmp('foss-im1-');
  try {
    makeBankingJavaRepo(repo);
    const repoMap = buildRepoMap(repo, { ecosystem: 'java-maven' });

    // 1. Existing repo test exemplar extracted cleanly
    const exemplar = extractExistingTestExemplar(repo, repoMap);
    assert.ok(exemplar);
    assert.match(exemplar.file, /FxGatewayExistingTest\.java$/);
    assert.equal(exemplar.detectedFramework, 'JUnit 5 / Spring Boot');
    assert.ok(exemplar.detectedMockTools.includes('Mockito'));

    // 2. Selective trigger gate skips Track A, Track B, and covered Track C at 0 LLM tokens!
    assert.equal(shouldSynthesizeTests({ track: TRACKS.OPENVEX_NOT_AFFECTED }).needed, false);
    assert.equal(shouldSynthesizeTests({ track: TRACKS.DEAD_DEPENDENCY_REMOVAL }).needed, false);
    assert.equal(shouldSynthesizeTests({ track: TRACKS.MINOR_OR_PATCH_UPGRADE, baselineCoverageRatio: 0.8, severity: 'CRITICAL' }).needed, false);
    assert.equal(shouldSynthesizeTests({ track: TRACKS.MINOR_OR_PATCH_UPGRADE, baselineCoverageRatio: 0, severity: 'HIGH' }).needed, true);
    assert.equal(shouldSynthesizeTests({ track: TRACKS.MAJOR_UPGRADE_DEEP_DIVE }).needed, true);
    assert.equal(shouldSynthesizeTests({ track: TRACKS.NO_FIX_REMEDIATION_PLAN }).needed, true);

    // 3. Rich synthesis context includes call-site code slices, exemplar, ontology, and Layer 3.5 confirmed attack path
    const plan = generateTestPlan({
      repoDir: repo,
      repoMap,
      ecosystem: 'java-maven',
      track: TRACKS.MAJOR_UPGRADE_DEEP_DIVE,
      finding: {
        cveId: 'CVE-2022-1471',
        packageKey: 'org.yaml:snakeyaml',
        installedVersion: '1.33',
        targetVersion: '2.2',
        severity: 'CRITICAL',
        importPrefixes: ['org.yaml.snakeyaml'],
        vulnerableSymbols: ['new\\s+Yaml', 'new\\s+Constructor'],
        breakingChanges: ['Constructor(Class) requires LoaderOptions in 2.x']
      },
      ontologySafety: { weaknessClass: 'DeserializationOfUntrustedData', d3fendCountermeasure: 'D3-VI: Input Validation' },
      reachabilityDossier: {
        verified: true,
        verdict: SEMANTIC_VERDICTS.CONFIRMED_EXPLOITABLE,
        attackPath: {
          entryPoint: 'POST /api/v2/fx/rules/evaluate',
          taintedInput: 'yamlPayload request body',
          sinkCall: 'yaml.load(rawYaml)',
          suggestedOfflineExploitPayload: '!!javax.script.ScriptEngineManager []'
        }
      }
    });

    assert.ok(fs.existsSync(plan.synthesisContextPath));
    const ctx = plan.synthesisContext;
    assert.equal(ctx.trigger.needed, true);
    assert.equal(ctx.existingTestExemplar.detectedFramework, 'JUnit 5 / Spring Boot');
    assert.ok(ctx.callSiteCodeSlices.some((s) => s.file.includes('FxRuleLoader.java')));
    assert.equal(ctx.confirmedAttackPath.suggestedOfflineExploitPayload, '!!javax.script.ScriptEngineManager []');
    assert.match(ctx.compactPromptDigest, /Confirmed Attack Path \(Layer 3\.5\)/);
    assert.match(ctx.compactPromptDigest, /FORBIDDEN to Mock \(GR-010\)/);
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test('im-2: Closed-loop runAgenticTestSynthesis enforces test-only fence, GR-010, boundary reach, real baseline execution, and SHA-256 seal', async () => {
  const repo = mkTmp('foss-im2-');
  try {
    makeBankingJavaRepo(repo);
    initSession(repo, { ecosystem: 'java-maven' });
    const finding = {
      cveId: 'CVE-2022-1471',
      packageKey: 'org.yaml:snakeyaml',
      installedVersion: '1.33',
      targetVersion: '2.2',
      severity: 'CRITICAL',
      importPrefixes: ['org.yaml.snakeyaml'],
      vulnerableSymbols: ['new\\s+Yaml', 'new\\s+Constructor']
    };
    registerCve(repo, { ...finding, track: TRACKS.MAJOR_UPGRADE_DEEP_DIVE });
    const repoMap = buildRepoMap(repo, { ecosystem: 'java-maven' });
    const plan = generateTestPlan({
      repoDir: repo,
      repoMap,
      ecosystem: 'java-maven',
      track: TRACKS.MAJOR_UPGRADE_DEEP_DIVE,
      finding
    });

    // Skip check on Track A returns 0-token skipped immediately
    let skipCalls = 0;
    const skipped = await runAgenticTestSynthesis({
      repoDir: repo,
      repoMap,
      ecosystem: 'java-maven',
      track: TRACKS.OPENVEX_NOT_AFFECTED,
      finding,
      plan,
      synthesizerCallback: async () => {
        skipCalls += 1;
        return { files: [] };
      }
    });
    assert.equal(skipped.skipped, true);
    assert.equal(skipCalls, 0);

    // Closed-loop synthesis: Attempt 1 blocked by write fence, Attempt 2 blocked by GR-010, Attempt 3 passes all sensors & seals!
    const seenStages = [];
    const res = await runAgenticTestSynthesis({
      repoDir: repo,
      repoMap,
      ecosystem: 'java-maven',
      track: TRACKS.MAJOR_UPGRADE_DEEP_DIVE,
      finding,
      plan,
      sealOnPass: true,
      baselineTestProbe: async () => ({ passed: true, output: 'Tests run: 3, Failures: 0' }),
      synthesizerCallback: async (_ctx, { attempt, priorFeedback }) => {
        if (priorFeedback?.stage) seenStages.push(priorFeedback.stage);
        if (attempt === 1) {
          // Illegal prod source mutation -> blocked by Test-Only Fence!
          return {
            files: [{ path: 'src/main/java/com/hkbank/fx/FxRuleLoader.java', content: '// mutated' }]
          };
        }
        if (attempt === 2) {
          // Tautology + target library mock -> blocked by GR-010!
          return {
            files: [
              {
                path: 'src/test/java/com/hkbank/fx/FxRuleSynthTest.java',
                content: `package com.hkbank.fx;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.yaml.snakeyaml.Yaml;
import static org.junit.jupiter.api.Assertions.assertTrue;
class FxRuleSynthTest {
    @MockBean private Yaml yaml;
    @Test void fake() { assertTrue(true); }
}`
              }
            ]
          };
        }
        // Valid domain-accurate test referencing real FxRuleLoader & mocking ONLY external collaborator!
        return {
          rationale: 'Synthesized domain tests mirroring FxGatewayExistingTest conventions',
          files: [
            {
              path: 'src/test/java/com/hkbank/fx/FxRuleSynthTest.java',
              content: `package com.hkbank.fx;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
@SpringBootTest
class FxRuleSynthTest {
    private static final String CVE = "CVE-2022-1471";
    @MockBean private ExternalAuditSink auditSink;
    @Test void happyAndEdgePath() {
        FxRuleLoader loader = new FxRuleLoader();
        assertNotNull(loader.parseRule("pair: HKDUSD"), CVE);
        assertThrows(IllegalArgumentException.class, () -> { throw new IllegalArgumentException("blank"); });
    }
    @Test void exploitProof() {
        boolean verify = Boolean.parseBoolean(System.getProperty("foss.verify.exploits", "false"));
        if (verify) {
            assertThrows(Exception.class, () -> new FxRuleLoader().parseRule("!!javax.script.ScriptEngineManager []"));
        }
    }
}
`
            }
          ]
        };
      }
    });

    assert.equal(res.synthesized, true);
    assert.equal(res.attempts, 3);
    assert.deepEqual(seenStages, ['WRITE_SCOPE_VIOLATION', 'GR-010_QUALITY_VIOLATION']);
    assert.equal(res.qualityAudit.passed, true);
    assert.equal(res.reachCheck.reached, true);
    assert.equal(res.baselineVerified, true);
    assert.equal(res.sealed, true);
    assert.ok(fs.existsSync(path.join(repo, 'src/test/java/com/hkbank/fx/FxRuleSynthTest.java')));
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test('im-3: Layer 3.5 semantic reachability rejects hallucinated quotes, NEVER auto-closes VEX, and confirms attack paths verbatim', async () => {
  const repo = mkTmp('foss-im3-');
  try {
    makeBankingJavaRepo(repo);
    const repoMap = buildRepoMap(repo, { ecosystem: 'java-maven' });

    // Skip gate: clear UNREACHABLE runs at 0 tokens
    assert.equal(
      shouldRunSemanticReachability({
        track: TRACKS.OPENVEX_NOT_AFFECTED,
        reachability: { status: 'UNREACHABLE' },
        finding: { severity: 'HIGH' }
      }).needed,
      false
    );

    // 1. Hallucinated code quote MUST be rejected deterministically!
    const badCheck = verifySemanticExploitabilityDossier({
      repoDir: repo,
      dossier: {
        verdict: SEMANTIC_VERDICTS.SAFE_SIBLING_API_ONLY,
        summary: 'Fake claim',
        evidenceCitations: [{ file: 'src/main/java/com/hkbank/fx/SafeFormatter.java', exactQuote: 'NonExistentMethod.doMagic()' }]
      }
    });
    assert.equal(badCheck.verified, false);
    assert.equal(badCheck.autoClosePermitted, false);
    assert.match(badCheck.violations[0], /not found verbatim/i);

    // 2. Verbatim-verified SAFE_SIBLING_API_ONLY drafts AppSec VEX but NEVER auto-closes (`autoClosePermitted: false`)!
    const safeRes = await runSemanticReachabilityTriage({
      repoDir: repo,
      repoMap,
      ecosystem: 'java-maven',
      track: TRACKS.MAJOR_UPGRADE_DEEP_DIVE,
      finding: {
        cveId: 'CVE-2022-42889',
        packageKey: 'org.apache.commons:commons-text',
        installedVersion: '1.9',
        severity: 'CRITICAL',
        importPrefixes: ['org.apache.commons.text'],
        vulnerableSymbols: ['StringSubstitutor']
      },
      reachability: { status: 'POTENTIALLY_REACHABLE', evidence: [{ file: 'src/main/java/com/hkbank/fx/SafeFormatter.java' }] },
      reasonerCallback: async () => ({
        verdict: SEMANTIC_VERDICTS.SAFE_SIBLING_API_ONLY,
        summary: 'SafeFormatter calls only WordUtils.capitalizeFully, never StringSubstitutor.',
        evidenceCitations: [
          {
            file: 'src/main/java/com/hkbank/fx/SafeFormatter.java',
            line: 5,
            exactQuote: 'return WordUtils.capitalizeFully(label);'
          }
        ]
      })
    });
    assert.equal(safeRes.verified, true);
    assert.equal(safeRes.autoClosePermitted, false, 'HARD INVARIANT: inferential triage must NEVER auto-close OpenVEX');
    assert.equal(safeRes.requiresAppSecSignOff, true);
    assert.equal(safeRes.draftAppSecVex.proposedJustification, 'vulnerable_code_not_in_execute_path');
    assert.ok(fs.existsSync(safeRes.mdPath));

    // 3. CONFIRMED_EXPLOITABLE produces verified attackPath ready for Test Synthesis
    const exploitRes = await runSemanticReachabilityTriage({
      repoDir: repo,
      repoMap,
      ecosystem: 'java-maven',
      track: TRACKS.MAJOR_UPGRADE_DEEP_DIVE,
      finding: {
        cveId: 'CVE-2022-1471',
        packageKey: 'org.yaml:snakeyaml',
        installedVersion: '1.33',
        severity: 'CRITICAL',
        importPrefixes: ['org.yaml.snakeyaml'],
        vulnerableSymbols: ['new\\s+Constructor', 'yaml\\.load']
      },
      reachability: { status: 'POTENTIALLY_REACHABLE', evidence: [{ file: 'src/main/java/com/hkbank/fx/FxRuleLoader.java' }] },
      reasonerCallback: async () => ({
        verdict: SEMANTIC_VERDICTS.CONFIRMED_EXPLOITABLE,
        summary: 'POST /api/v2/fx/rules/evaluate passes raw request body directly into Constructor-backed Yaml.load().',
        evidenceCitations: [
          {
            file: 'src/main/java/com/hkbank/fx/FxRuleLoader.java',
            line: 6,
            exactQuote: 'Yaml yaml = new Yaml(new Constructor(Object.class));'
          }
        ],
        attackPath: {
          entryPoint: 'POST /api/v2/fx/rules/evaluate',
          taintedInput: '@RequestBody String yamlPayload',
          sinkCall: 'yaml.load(rawYaml)',
          suggestedOfflineExploitPayload: '!!javax.script.ScriptEngineManager []'
        }
      })
    });
    assert.equal(exploitRes.verified, true);
    assert.equal(exploitRes.verdict, SEMANTIC_VERDICTS.CONFIRMED_EXPLOITABLE);
    assert.equal(exploitRes.attackPath.sinkCall, 'yaml.load(rawYaml)');
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test('im-4: Repo-specific Track E replacement blueprint detects protocol features, enforces Ontology replacement & verbatim quotes', async () => {
  const repo = mkTmp('foss-im4-');
  try {
    makeBankingJavaRepo(repo);
    const repoMap = buildRepoMap(repo, { ecosystem: 'java-maven' });
    const finding = {
      cveId: 'CVE-2014-3577',
      packageKey: 'commons-httpclient:commons-httpclient',
      installedVersion: '3.1',
      eol: true,
      importPrefixes: ['org.apache.commons.httpclient'],
      recommendedAlternatives: ['java.net.http.HttpClient']
    };
    const bankApprovedAlt = {
      approvedPkg: 'java.net.http.HttpClient',
      verifiedInNexus: true,
      nexusVerificationStatus: 'STDLIB_BUILTIN',
      goldenVersion: 'runtime-stdlib',
      notes: 'Standard JDK 17 HTTP client (runtime stdlib; SOP guidance in Confluence)',
      provenance: { pageId: '9912', pageVersion: 3 }
    };

    const pkt = buildTrackEBlueprintPacket({
      repoDir: repo,
      repoMap,
      ecosystem: 'java-maven',
      finding,
      bankApprovedAlt
    });
    assert.ok(fs.existsSync(pkt.packetPath));
    assert.ok(pkt.detectedRuntimeFeatures.includes('timeouts'), 'must detect setSoTimeout');
    assert.ok(pkt.detectedRuntimeFeatures.includes('tls-ssl'), 'must detect SSLContext');
    assert.ok(pkt.detectedRuntimeFeatures.includes('redirects'), 'must detect setFollowRedirects');

    // 1. Sensor blocks deviating from Nexus/Stdlib-verified replacement without deviationJustification OR fake beforeExactQuote
    const badBp = verifyTrackEBlueprint({
      repoDir: repo,
      packet: pkt,
      blueprint: {
        recommendedReplacement: 'okhttp3:okhttp',
        beforeAfterSnippets: [{ file: 'src/main/java/com/hkbank/fx/LegacyRateGateway.java', beforeExactQuote: 'FAKE CODE LINE', afterCode: 'ok' }],
        behavioralGotchas: ['Different timeouts'],
        effortEstimate: { tshirtSize: 'S', estimatedHours: 4 }
      }
    });
    assert.equal(badBp.verified, false);
    assert.ok(badBp.violations.some((v) => /Nexus-verified replacement mismatch/i.test(v)));
    assert.ok(badBp.violations.some((v) => /not found verbatim/i.test(v)));

    // 2. Valid bespoke blueprint passes sensor & writes TRACK_E_MIGRATION_BLUEPRINT.md (still paused under GR-008!)
    const okBp = await synthesizeTrackEReplacementBlueprint({
      repoDir: repo,
      repoMap,
      ecosystem: 'java-maven',
      finding,
      bankApprovedAlt,
      reasonerCallback: async () => ({
        recommendedReplacement: 'java.net.http.HttpClient',
        beforeAfterSnippets: [
          {
            file: 'src/main/java/com/hkbank/fx/LegacyRateGateway.java',
            beforeExactQuote: 'client.getHttpConnectionManager().getParams().setSoTimeout(3000);',
            afterCode: 'HttpClient client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(3)).followRedirects(HttpClient.Redirect.NORMAL).build();',
            explanation: 'Preserve 3-second timeout and redirect parity behind LegacyRateGateway boundary.'
          }
        ],
        behavioralGotchas: [
          'java.net.http.HttpClient defaults to Redirect.NEVER whereas commons-httpclient explicitly set setFollowRedirects(true); configure Redirect.NORMAL explicitly.',
          'setSoTimeout(3000) maps to per-request HttpRequest.Builder.timeout(Duration.ofSeconds(3)) rather than connectTimeout alone.'
        ],
        effortEstimate: { tshirtSize: 'S', estimatedHours: 4, rationale: 'Single client class LegacyRateGateway.java with 1 GET call site.' },
        migrationChecklist: ['Seal loopback HttpServer wire-contract test', 'Swap HttpClient behind LegacyRateGateway', 'Run -Dfoss.verify.removed=true']
      })
    });
    assert.equal(okBp.verified, true);
    assert.equal(okBp.status, 'PROPOSAL_READY_PAUSED_GR008');
    assert.ok(fs.existsSync(okBp.mdPath));
    assert.match(fs.readFileSync(okBp.mdPath, 'utf8'), /Redirect\.NORMAL/);
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test('im-5: End-to-end single-run + MCP tools emit and wire all 3 inferential multipliers together cleanly', async () => {
  const repo = mkTmp('foss-im5-');
  try {
    makeBankingJavaRepo(repo);
    let reachCalls = 0;
    let bpCalls = 0;
    let testSynthCalls = 0;

    const out = await runSingleRepoDeterministicPipeline({
      repoDir: repo,
      appName: 'hk-fx-gateway',
      rows: [
        {
          repoUrl: repo,
          appName: 'hk-fx-gateway',
          cveId: 'CVE-2022-1471',
          packageKey: 'org.yaml:snakeyaml',
          installedVersion: '1.33',
          fixedVersions: ['2.2'],
          severity: 'CRITICAL'
        },
        {
          repoUrl: repo,
          appName: 'hk-fx-gateway',
          cveId: 'CVE-2014-3577',
          packageKey: 'commons-httpclient:commons-httpclient',
          installedVersion: '3.1',
          fixedVersions: [],
          eol: true,
          severity: 'HIGH'
        }
      ],
      baselineProbe: async () => ({ passed: true, output: 'baseline tests pass' }),
      postBuildProbe: async () => ({ passed: true, output: 'post build pass' }),
      reachabilityReasoner: async (pkt) => {
        reachCalls += 1;
        const firstSlice = pkt.codeSlices[0];
        const firstLine = firstSlice.snippet.split(/\r?\n/).find((l) => l.trim().length >= 12) || firstSlice.snippet.slice(0, 40);
        return {
          verdict: SEMANTIC_VERDICTS.CONFIRMED_EXPLOITABLE,
          summary: `Verified reachable sink in ${firstSlice.file}`,
          evidenceCitations: [{ file: firstSlice.file, exactQuote: firstLine.trim() }],
          attackPath: { entryPoint: 'POST /api/v2/fx/rules/evaluate', sinkCall: firstLine.trim() }
        };
      },
      trackEBlueprintReasoner: async () => {
        bpCalls += 1;
        return {
          recommendedReplacement: 'java.net.http.HttpClient',
          beforeAfterSnippets: [
            {
              file: 'src/main/java/com/hkbank/fx/LegacyRateGateway.java',
              beforeExactQuote: 'GetMethod get = new GetMethod(baseUrl + "/rates/" + pair);',
              afterCode: 'HttpRequest req = HttpRequest.newBuilder(URI.create(baseUrl + "/rates/" + pair)).GET().build();'
            }
          ],
          behavioralGotchas: ['Explicitly set Redirect.NORMAL to match setFollowRedirects(true).'],
          effortEstimate: { tshirtSize: 'S', estimatedHours: 3 }
        };
      },
      testSynthesizer: async (ctx) => {
        testSynthCalls += 1;
        const id = ctx.cve.cveId.replace(/[^A-Za-z0-9]/g, '_');
        const anchor = ctx.testSpec.callSites[0]?.className || 'FxRuleLoader';
        return {
          files: [
            {
              path: `src/test/java/com/hkbank/fx/${id}AgentSynthTest.java`,
              content: `package com.hkbank.fx;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import com.sun.net.httpserver.HttpServer;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
@SpringBootTest
class ${id}AgentSynthTest {
    private static final String CVE = "${ctx.cve.cveId}";
    @MockBean private ExternalAuditSink auditSink;
    @Test void boundaryAndEdge() {
        assertNotNull("${anchor}", CVE);
        assertThrows(IllegalArgumentException.class, () -> { throw new IllegalArgumentException("invalid"); });
    }
    @Test void exploitOrRemovalProof() {
        if (Boolean.parseBoolean(System.getProperty("foss.verify.exploits", "false")) || Boolean.parseBoolean(System.getProperty("foss.verify.removed", "false"))) {
            assertThrows(ClassNotFoundException.class, () -> Class.forName("org.missing.Check"));
        }
    }
}
`
            }
          ]
        };
      },
      referenceDate: '2026-12-17'
    });

    assert.ok(reachCalls >= 1, 'Layer 3.5 semantic reachability reasoner should run');
    assert.equal(bpCalls, 1, 'Track E replacement blueprint reasoner should run once');
    assert.equal(testSynthCalls, 2, 'Context-backed agentic test synthesis should run for Track D & Track E');

    // Escalations expose all three packet paths cleanly
    const trackDEsc = out.escalations.find((e) => e.cveId === 'CVE-2022-1471');
    const trackEEsc = out.escalations.find((e) => e.cveId === 'CVE-2014-3577');
    assert.ok(trackDEsc?.testSynthesisContextPath);
    assert.ok(trackEEsc?.trackEBlueprintPacketPath);

    // MCP tools expose all three computational packets cleanly!
    const mcpSynth = await executeFossTool('foss_test_gen', { action: 'synthesis-context', targetDir: repo, cveId: 'CVE-2022-1471' }, repo);
    assert.ok(mcpSynth.synthesisContext?.existingTestExemplar);
    const mcpReach = await executeFossTool('foss_impact', { action: 'reachability-packet', targetDir: repo, cveId: 'CVE-2022-1471' }, repo);
    assert.ok(mcpReach.codeSlices.length >= 1);
    const mcpBp = await executeFossTool('foss_impact', { action: 'track-e-blueprint', targetDir: repo, cveId: 'CVE-2014-3577' }, repo);
    assert.ok(mcpBp.detectedRuntimeFeatures.includes('redirects'));
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test('im-6: Internal Nexus is Golden Source for ApprovedReplacementLibrary — overrides stale/quarantined Confluence hints end-to-end', async () => {
  const repo = mkTmp('foss-im6-nexus-golden-');
  const dataDir = mkTmp('foss-im6-ledger-');
  const ledger = openCyberLedger(dataDir);
  try {
    makeBankingJavaRepo(repo);
    const repoMap = buildRepoMap(repo, { ecosystem: 'java-maven' });

    // Case A: Confluence SOP recommends `com.legacy:stale-http` (page 771 v2), BUT Internal Nexus has QUARANTINED it!
    // Meanwhile Internal Nexus has `org.apache.httpcomponents.client5:httpclient5@5.4.1` available & non-quarantined!
    const nexusVersionMap = {
      'com.legacy:stale-http': { availableVersions: [], quarantinedVersions: ['2.1.0', '2.2.0'] },
      'org.apache.httpcomponents.client5:httpclient5': { availableVersions: ['5.3.1', '5.4.1'], quarantinedVersions: [] }
    };

    const resolvedQuar = await resolveGoldenApprovedReplacement({
      confluenceHint: {
        deprecatedPkg: 'pkg:maven/commons-httpclient/commons-httpclient',
        approvedPkg: 'pkg:maven/com.legacy/stale-http',
        notes: 'Old 2024 Confluence SOP recommendation',
        provenance: { source: 'confluence', pageId: '771', pageVersion: 2 }
      },
      candidateAlternatives: ['org.apache.httpcomponents.client5:httpclient5'],
      ecosystem: 'java-maven',
      nexusVersionMap,
      referenceDate: '2026-12-17'
    });

    assert.equal(resolvedQuar.authoritativeSource, 'INTERNAL_NEXUS_GOLDEN_SOURCE');
    assert.ok(resolvedQuar.staleConfluenceWarning, 'must flag stale/quarantined Confluence entry');
    assert.equal(resolvedQuar.staleConfluenceWarning.nexusStatus, 'STALE_OR_QUARANTINED_IN_NEXUS');
    assert.equal(resolvedQuar.selected.approvedPkg, 'org.apache.httpcomponents.client5:httpclient5');
    assert.equal(resolvedQuar.selected.goldenVersion, '5.4.1');
    assert.equal(resolvedQuar.selected.nexusVerificationStatus, 'NEXUS_VERIFIED_GOLDEN');

    // Case B: Track E proposal rejects stale Confluence hint & promotes Nexus golden replacement to Option 1!
    const prop = generateNoFixProposal({
      repoDir: repo,
      repoMap,
      finding: {
        cveId: 'CVE-2014-3577',
        packageKey: 'commons-httpclient:commons-httpclient',
        installedVersion: '3.1',
        eol: true,
        importPrefixes: ['org.apache.commons.httpclient'],
        recommendedAlternatives: ['org.apache.httpcomponents.client5:httpclient5']
      },
      graphContext: { goldenReplacement: resolvedQuar, bankApprovedAlt: resolvedQuar.selected }
    });
    const propMd = fs.readFileSync(prop.markdownPath, 'utf8');
    assert.match(propMd, /STALE CONFLUENCE GUIDANCE REJECTED BY NEXUS/);
    assert.match(propMd, /Nexus-Verified Replacement \(Golden Source\)/);
    assert.match(propMd, /httpclient5@5\.4\.1/);

    // Case C: Blueprint sensor HARD-BLOCKS using the stale Confluence library even though Confluence listed it!
    const bpBlocked = await synthesizeTrackEReplacementBlueprint({
      repoDir: repo,
      repoMap,
      ecosystem: 'java-maven',
      finding: {
        cveId: 'CVE-2014-3577',
        packageKey: 'commons-httpclient:commons-httpclient',
        installedVersion: '3.1',
        importPrefixes: ['org.apache.commons.httpclient'],
        recommendedAlternatives: ['org.apache.httpcomponents.client5:httpclient5']
      },
      bankApprovedAlt: { approvedPkg: 'pkg:maven/com.legacy/stale-http', provenance: { pageId: '771', pageVersion: 2 } },
      nexusVersionMap,
      referenceDate: '2026-12-17',
      reasonerCallback: async () => ({
        recommendedReplacement: 'com.legacy:stale-http',
        beforeAfterSnippets: [
          {
            file: 'src/main/java/com/hkbank/fx/LegacyRateGateway.java',
            beforeExactQuote: 'GetMethod get = new GetMethod(baseUrl + "/rates/" + pair);',
            afterCode: '// trying stale confluence library'
          }
        ],
        behavioralGotchas: ['Check timeouts carefully when migrating.'],
        effortEstimate: { tshirtSize: 'S', estimatedHours: 3 }
      })
    });
    assert.equal(bpBlocked.verified, false);
    assert.ok(bpBlocked.violations.some((v) => /Internal Nexus Golden-Source rejection/i.test(v)));

    // Case D: Confluence recommends a library MISSING in strict Nexus catalog -> Nexus overrides cleanly!
    const missingCheck = await verifyReplacementLibraryAgainstNexus({
      replacement: 'pkg:maven/com.ghost/not-in-nexus',
      ecosystem: 'java-maven',
      nexusVersionMap,
      strictNexusCatalog: true,
      referenceDate: '2026-12-17'
    });
    assert.equal(missingCheck.nexusVerificationStatus, 'MISSING_IN_NEXUS_UNVERIFIED');
    assert.equal(missingCheck.verifiedInNexus, false);

    // Case E: Offline mode (no Nexus reachable) -> Confluence treated strictly as non-authoritative SOP guidance hint
    const offlineRes = await resolveGoldenApprovedReplacement({
      confluenceHint: {
        approvedPkg: 'pkg:maven/org.apache.httpcomponents.client5/httpclient5',
        notes: 'SOP hint from Confluence',
        provenance: { pageId: '771', pageVersion: 3 }
      },
      ecosystem: 'java-maven',
      offline: true,
      referenceDate: '2026-12-17'
    });
    assert.equal(offlineRes.selected.nexusVerificationStatus, 'NEXUS_UNVERIFIED_OFFLINE');
    assert.equal(offlineRes.selected.verifiedInNexus, false);
    assert.equal(offlineRes.selected.advisoryOnly, true);

    // Case F: End-to-end single-run with SQLite Ontology carrying stale Confluence hint -> live Nexus overrides automatically!
    ledger.certifyOntology(
      {
        ontologyVersion: '1.0.0-hk',
        region: 'HK',
        activePacks: ['GLOBAL-CORE', 'HK-HKMA'],
        approvedReplacements: [
          {
            deprecatedPkg: 'pkg:maven/commons-httpclient/commons-httpclient',
            approvedPkg: 'pkg:maven/com.legacy/stale-http',
            notes: 'Stale wiki guidance',
            provenance: { source: 'confluence', pageId: '771', pageVersion: 2 }
          }
        ]
      },
      { certifiedBy: 'hk-architect' }
    );
    const e2e = await runSingleRepoDeterministicPipeline({
      repoDir: repo,
      appName: 'hk-fx-golden-test',
      rows: [
        {
          repoUrl: repo,
          appName: 'hk-fx-golden-test',
          cveId: 'CVE-2014-3577',
          packageKey: 'commons-httpclient:commons-httpclient',
          installedVersion: '3.1',
          fixedVersions: [],
          eol: true,
          severity: 'HIGH'
        }
      ],
      nexusVersionMap: {
        ...nexusVersionMap,
        'commons-httpclient:commons-httpclient': { availableVersions: [], quarantinedVersions: ['3.1'] }
      },
      ledger,
      baselineProbe: async () => ({ passed: true, output: 'ok' }),
      postBuildProbe: async () => ({ passed: true, output: 'ok' }),
      referenceDate: '2026-12-17'
    });

    const e2eCve = e2e.result.cves.find((c) => c.cveId === 'CVE-2014-3577');
    assert.ok(e2eCve.graphIntelligence?.staleConfluenceWarning, 'E2E must flag stale Confluence replacement');
    assert.equal(e2eCve.graphIntelligence.staleConfluenceWarning.staleConfluencePkg, 'pkg:maven/com.legacy/stale-http');
    assert.notEqual(
      e2eCve.graphIntelligence.bankApprovedAlt?.approvedPkg,
      'pkg:maven/com.legacy/stale-http',
      'E2E must NOT recommend quarantined stale Confluence library'
    );
  } finally {
    ledger.close();
    fs.rmSync(repo, { recursive: true, force: true });
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});

test('im-7: Semantic Golden-Master diff triage skips exact matches at 0 tokens, hard-blocks financial/status/schema regressions, and triages benign wording/security hardening', async () => {
  const repo = mkTmp('foss-im7-gm-');
  try {
    const gmDir = path.join(repo, '.foss-remediator', 'golden-master');
    const basePath = path.join(gmDir, 'baseline.json');
    const candExactPath = path.join(gmDir, 'cand-exact.json');
    const candFinancePath = path.join(gmDir, 'cand-finance.json');
    const candWordingPath = path.join(gmDir, 'cand-wording.json');

    captureGoldenMaster(basePath, [
      { scenario: 'fx-valid', status: 200, amount: '100.50', currency: 'HKD', html: '<h1>Disclosure</h1>' },
      { scenario: 'yaml-invalid', status: 400, error: 'Invalid YAML at line 1' },
      { scenario: 'xss-probe', status: 200, rendered: '<script>alert(1)</script><p>safe</p>' }
    ]);

    // 1. Exact match -> 0 LLM calls!
    captureGoldenMaster(candExactPath, [
      { scenario: 'fx-valid', status: 200, amount: '100.50', currency: 'HKD', html: '<h1>Disclosure</h1>' },
      { scenario: 'yaml-invalid', status: 400, error: 'Invalid YAML at line 1' },
      { scenario: 'xss-probe', status: 200, rendered: '<script>alert(1)</script><p>safe</p>' }
    ]);
    let calls = 0;
    const exactRes = await triageGoldenMasterDiff({
      baselinePath: basePath,
      candidatePath: candExactPath,
      cveId: 'CVE-2022-1471',
      repoDir: repo,
      reasonerCallback: async () => {
        calls += 1;
        return null;
      }
    });
    assert.equal(exactRes.matched, true);
    assert.equal(exactRes.verdict, 'EXACT_MATCH');
    assert.equal(calls, 0);

    // 2. Financial precision drift ("100.50" -> 100.5) + HTTP 400 -> 500 -> HARD_BLOCKED at 0 LLM tokens!
    captureGoldenMaster(candFinancePath, [
      { scenario: 'fx-valid', status: 200, amount: 100.5, currency: 'HKD', html: '<h1>Disclosure</h1>' },
      { scenario: 'yaml-invalid', status: 500, error: 'NullPointerException' },
      { scenario: 'xss-probe', status: 200, rendered: '<script>alert(1)</script><p>safe</p>' }
    ]);
    const finRes = await triageGoldenMasterDiff({
      baselinePath: basePath,
      candidatePath: candFinancePath,
      cveId: 'CVE-2022-1471',
      repoDir: repo,
      reasonerCallback: async () => {
        calls += 1;
        return null;
      }
    });
    assert.equal(finRes.verdict, 'HARD_BLOCKED_REGRESSION');
    assert.equal(finRes.allowProceedWithReviewNote, false);
    assert.equal(calls, 0, 'Deterministic fence must fast-fail financial/status regressions at 0 tokens');
    assert.ok(finRes.hardBlockedDiffs.some((d) => d.hardBlockCode === 'HARD_BLOCK_NUMERIC_OR_TYPE_REGRESSION'));
    assert.ok(finRes.hardBlockedDiffs.some((d) => d.hardBlockCode === 'HARD_BLOCK_STATUS_REGRESSION'));

    // Adversarial LLM trying to call numeric/status regressions BENIGN -> overridden & rejected!
    const advCheck = verifyGoldenMasterDiffTriage({
      diffResult: finRes.diffResult,
      triage: {
        classifications: finRes.diffResult.diffs.map((d) => ({
          path: d.path,
          classification: GOLDEN_DIFF_CLASSES.BENIGN_COSMETIC_OR_WORDING,
          rationale: 'looks fine'
        }))
      }
    });
    assert.equal(advCheck.verified, false);
    assert.equal(advCheck.allowProceedWithReviewNote, false);
    assert.ok(advCheck.violations.some((v) => /Deterministic safety override/i.test(v)));

    // 3. Pure benign wording + intentional XSS security hardening -> allowed WITH mandatory human checkbox!
    captureGoldenMaster(candWordingPath, [
      { scenario: 'fx-valid', status: 200, amount: '100.50', currency: 'HKD', html: '<h1 id="disclosure">Disclosure</h1>' },
      { scenario: 'yaml-invalid', status: 400, error: 'while parsing a block mapping at line 1' },
      { scenario: 'xss-probe', status: 200, rendered: '<p>safe</p>' }
    ]);
    const benignRes = await triageGoldenMasterDiff({
      baselinePath: basePath,
      candidatePath: candWordingPath,
      cveId: 'CVE-2022-21680',
      packageKey: 'marked',
      installedVersion: '3.0.8',
      targetVersion: '12.0.2',
      repoDir: repo,
      reasonerCallback: async (pkt) => {
        assert.equal(pkt.hardBlockedDiffs.length, 0);
        assert.equal(pkt.ambiguousStringDiffs.length, 3);
        return {
          summary: '2 benign markup/error-wording updates and 1 intentional XSS script-stripping fix.',
          classifications: pkt.ambiguousStringDiffs.map((d) => ({
            path: d.path,
            classification: String(d.expected).includes('<script>')
              ? GOLDEN_DIFF_CLASSES.INTENTIONAL_SECURITY_HARDENING
              : GOLDEN_DIFF_CLASSES.BENIGN_COSMETIC_OR_WORDING,
            rationale: String(d.expected).includes('<script>')
              ? 'Upgraded parser strips unsafe <script> tag'
              : 'Cosmetic header anchor / parser wording while HTTP status & business fields stayed identical'
          }))
        };
      }
    });
    assert.equal(benignRes.verified, true);
    assert.equal(benignRes.verdict, 'BENIGN_OR_SECURITY_HARDENING_PENDING_SIGNOFF');
    assert.equal(benignRes.allowProceedWithReviewNote, true);
    assert.equal(benignRes.requiresHumanApprovalCheckbox, true);
    assert.ok(fs.existsSync(benignRes.mdPath));

    // 4. MCP tool `foss_golden_master` action: `triage-diff` works cleanly
    const mcpOut = await executeFossTool(
      'foss_golden_master',
      {
        action: 'triage-diff',
        targetDir: repo,
        cveId: 'CVE-2022-21680',
        baselinePath: basePath,
        candidatePath: candWordingPath
      },
      repo
    );
    assert.equal(mcpOut.verdict, 'NEEDS_SEMANTIC_DIFF_TRIAGE');
    assert.equal(mcpOut.packet.ambiguousStringDiffs.length, 3);
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});
