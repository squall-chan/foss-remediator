import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';

import { resolveAdaptiveBuildTimeoutMs, spawnAsync } from '../lib/exec-async.mjs';
import { analyzeMajorUpgradeFailureModes, detectRetiredOrChangedMethodImpacts } from '../lib/major-upgrade-failure-modes.mjs';
import { generateTestPlan, auditStructuredTestComments } from '../lib/test-generator.mjs';
import { buildTrackDRemediationPacket } from '../lib/impact-analyzer.mjs';
import { DYNAMIC_PIVOTS, FIXING_TIER_PRIORITY, buildPassFeedbackPacket, runDynamicRemediationLoop } from '../lib/dynamic-remediation-loop.mjs';
import { exportExecutivePortfolioExcel, exportRepoCveBreakdownExcel, inspectXlsxZipEntries } from '../lib/excel-exporter.mjs';
import { buildTieredPrPackagesForRepo, compressRepoBundleExtreme, compressRepoBundleExtremeAsync, resolveWorkspaceRepoOutputDir } from '../lib/tiered-pr-packager.mjs';
import { writeEvidenceBundle, writeHumanReviewReport } from '../lib/evidence-bundler.mjs';
import { aggregatePortfolioResults, writeExecutivePortfolioSummary } from '../lib/portfolio-orchestrator.mjs';
import { buildRepoMap } from '../lib/repo-map.mjs';
import { buildCodeGraphSqlite } from '../lib/code-graph-sqlite.mjs';
import { initSession, registerCve, TRACKS } from '../lib/state-machine.mjs';
import { validateMarkdownFormat } from '../lib/markdown-lint.mjs';

function makeTmpDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('v7-1 (Req 1): Track D/E LLM packets embed original call-site surrounding lines, retired-method fixes, failure modes & Confluence architecture', () => {
  const repoDir = makeTmpDir('foss-v7-trackd-');
  try {
    fs.mkdirSync(path.join(repoDir, 'src', 'main', 'java', 'com', 'bank'), { recursive: true });
    fs.writeFileSync(
      path.join(repoDir, 'pom.xml'),
      `<project><modelVersion>4.0.0</modelVersion><groupId>com.bank</groupId><artifactId>fx-rates</artifactId><version>1.0.0</version>
      <dependencies><dependency><groupId>org.yaml</groupId><artifactId>snakeyaml</artifactId><version>1.33</version></dependency></dependencies></project>`,
      'utf8'
    );
    fs.writeFileSync(
      path.join(repoDir, 'src', 'main', 'java', 'com', 'bank', 'RateConfigLoader.java'),
      [
        'package com.bank;',
        'import java.util.Map;',
        'import org.yaml.snakeyaml.Yaml;',
        'import org.yaml.snakeyaml.constructor.Constructor;',
        '',
        'public class RateConfigLoader {',
        '  public String loadCurrencyCode(String rawYaml) {',
        '    // Critical banking FX rate loader — called on every payment tick',
        '    Yaml yaml = new Yaml(new Constructor(Map.class));',
        '    Map<String, Object> parsed = yaml.load(rawYaml);',
        '    if (parsed == null) return "HKD";',
        '    return String.valueOf(parsed.get("currency"));',
        '  }',
        '}'
      ].join('\n'),
      'utf8'
    );

    const repoMap = buildRepoMap(repoDir, { ecosystem: 'java-maven' });
    buildCodeGraphSqlite(repoDir, { ecosystem: 'java-maven' });

    const sdlcContext = {
      agentFiles: [{ path: 'Agent.md' }],
      confluencePages: [
        {
          title: 'HK FX Rates Architecture & Zero-Downtime Invariants',
          url: 'https://confluence.internal/display/FX/Architecture',
          loaded: true,
          excerpt: 'RateConfigLoader runs in strict low-latency hot path; must reject arbitrary YAML class tags while preserving HKD fallback.'
        }
      ],
      sdlcDirectives: ['Never break HKD null fallback contract on empty FX YAML payloads.']
    };

    const finding = {
      cveId: 'CVE-2022-1471',
      packageKey: 'org.yaml:snakeyaml',
      installedVersion: '1.33',
      targetVersion: '2.2',
      severity: 'CRITICAL',
      cvss: 9.8,
      kev: true,
      cwe: 'CWE-502',
      importPrefixes: ['org.yaml.snakeyaml'],
      vulnerableSymbols: ['\\bYaml\\b', '\\bConstructor\\b', '\\bload\\b']
    };

    const plan = generateTestPlan({
      repoDir,
      repoMap,
      ecosystem: 'java-maven',
      track: TRACKS.MAJOR_UPGRADE_DEEP_DIVE,
      finding,
      reachability: { status: 'REACHABLE', evidence: [{ file: 'src/main/java/com/bank/RateConfigLoader.java', line: 9 }] },
      sdlcContext,
      buildErrorOutput: 'error: no suitable constructor found for Constructor(Class<Map>)'
    });

    const ctx = plan.synthesisContext;
    assert.ok(ctx.callSiteCodeSlices.length >= 1, 'Must extract original repo call-site slice');
    const siteWithLines = ctx.callSiteCodeSlices.find((s) => s.surroundingCodeWithLines && s.surroundingCodeWithLines.includes('>>>'));
    assert.ok(siteWithLines, 'Call-site slice must contain line-numbered surrounding code with >>> marker');
    assert.ok(siteWithLines.surroundingCodeWithLines.includes('new Yaml(new Constructor(Map.class))'));

    assert.equal(ctx.retiredMethodImpacts.hasRetiredMethodBreaks, true, 'Must detect retired SnakeYAML 2.0 constructor & live compiler break');
    assert.ok(ctx.retiredMethodImpacts.impacts.some((i) => i.concreteFixStrategy.includes('LoaderOptions')));
    assert.ok(ctx.retiredMethodImpacts.impacts.some((i) => i.source === 'LIVE_BUILD_ERROR_FEEDBACK'));

    assert.ok(ctx.confluenceArchitectureContext, 'Must embed repo Confluence architecture context');
    assert.ok(ctx.compactPromptDigest.includes('HK FX Rates Architecture'), 'Prompt digest must feed Confluence architecture to LLM');
    assert.ok(ctx.compactPromptDigest.includes('LoaderOptions'), 'Prompt digest must feed retired-method fix guidance to LLM');

    const trackDPacket = buildTrackDRemediationPacket({
      repoDir,
      finding,
      repoMap,
      sdlcContext,
      testSynthesisContext: ctx,
      buildErrorOutput: 'no suitable constructor found for Constructor(Class<Map>)'
    });
    assert.ok(trackDPacket.compactPromptDigest.includes('[TRACK D MAJOR UPGRADE REMEDIATION & TEST PACKET'));
    assert.ok(trackDPacket.retiredMethods.length >= 1);
    assert.ok(trackDPacket.confluenceArchitectureContext.confluencePages.length === 1);
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
  }
});

test('v7-2 (Req 2): Dynamic LLM-reasoned OODA loop follows fixing-tiering priority & adjusts timeout + retired-method fixes at runtime', async () => {
  const repoDir = makeTmpDir('foss-v7-ooda-');
  try {
    fs.mkdirSync(path.join(repoDir, 'src'), { recursive: true });
    fs.writeFileSync(
      path.join(repoDir, 'src', 'Loader.java'),
      'public class Loader {\n  Object load() { return new Constructor(String.class); }\n}\n',
      'utf8'
    );

    const seenPackets = [];
    const seenTimeouts = [];
    let passCount = 0;

    const res = await runDynamicRemediationLoop({
      repoDir,
      appName: 'fx-rates',
      ecosystem: 'java-maven',
      activeCves: [
        { cveId: 'CVE-2022-1471', packageKey: 'org.yaml:snakeyaml', installedVersion: '1.33', targetVersion: '2.2' }
      ],
      initialBuildResult: {
        passed: false,
        exitCode: 124,
        error: 'Process timed out after 300000ms: mvn test'
      },
      buildTimeoutMs: 300_000,
      maxPasses: 5,
      architectCallback: async (packet) => {
        seenPackets.push(packet);
        passCount++;
        if (passCount === 1) {
          assert.deepEqual(packet.fixingTierPriority, FIXING_TIER_PRIORITY);
          assert.equal(packet.isBuildTimeoutFailure, true);
          assert.ok(packet.compactPromptDigest.includes('TIER_1_QUICK_WINS -> TIER_2_TRACK_D_MAJOR -> TIER_3_TRACK_E_NOFIX_EOL'));
          return {
            pivot: DYNAMIC_PIVOTS.PIVOT_EXTEND_BUILD_TIMEOUT,
            timeoutMultiplier: 2.0,
            rationale: 'Slow integration suite timed out legitimately — extend build timeout instead of failing.'
          };
        }
        // Pass 2 observes retired constructor compiler error -> generates surgical fix!
        assert.ok(packet.retiredMethodImpacts.hasRetiredMethodBreaks);
        return {
          pivot: DYNAMIC_PIVOTS.PIVOT_CODEMOD_OR_ADAPTER,
          rationale: 'Adapt retired SnakeYAML Constructor(Class) to Constructor(Class, new LoaderOptions())',
          fileEdits: [
            {
              path: 'src/Loader.java',
              target: 'new Constructor(String.class)',
              replacement: 'new Constructor(String.class, new LoaderOptions())'
            }
          ]
        };
      },
      buildProbe: async ({ action, timeoutMs }) => {
        seenTimeouts.push({ action, timeoutMs });
        if (action === DYNAMIC_PIVOTS.PIVOT_EXTEND_BUILD_TIMEOUT) {
          return {
            passed: false,
            exitCode: 1,
            output: 'COMPILATION ERROR: no suitable constructor found for Constructor(Class<String>)'
          };
        }
        const updated = fs.readFileSync(path.join(repoDir, 'src', 'Loader.java'), 'utf8');
        return {
          passed: updated.includes('new LoaderOptions()'),
          exitCode: updated.includes('new LoaderOptions()') ? 0 : 1,
          output: updated.includes('new LoaderOptions()') ? 'BUILD SUCCESS' : 'BUILD FAILURE'
        };
      }
    });

    assert.equal(res.recovered, true, 'Dynamic OODA loop must recover after timeout extension + retired-method fix');
    assert.equal(seenTimeouts[0].timeoutMs, 600_000, 'PIVOT_EXTEND_BUILD_TIMEOUT must scale timeout dynamically from 300s to 600s');
    assert.equal(seenPackets.length, 2);
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
  }
});

test('v7-3 (Req 3): Generous ecosystem-aware build timeouts + activity-aware spawnAsync extension never kill actively progressing slow builds', async () => {
  // 3a. Generous ecosystem defaults + multi-module/historical scaling
  const mavenDef = resolveAdaptiveBuildTimeoutMs({ ecosystem: 'java-maven', phase: 'build' });
  assert.ok(mavenDef.timeoutMs >= 1_200_000, 'Java/Maven default build timeout must be >= 20 min');
  const multiMod = resolveAdaptiveBuildTimeoutMs({ ecosystem: 'java-maven', phase: 'build', moduleCount: 4, repoFileCount: 400 });
  assert.ok(multiMod.timeoutMs > mavenDef.timeoutMs, 'Multi-module large repos must automatically get extra timeout headroom');
  const slowHist = resolveAdaptiveBuildTimeoutMs({ ecosystem: 'node-npm', phase: 'build', historicalDurationMs: 600_000 });
  assert.ok(slowHist.timeoutMs >= 1_500_000, 'Historically slow repos must scale >= 2.5x historical duration');
  const appDef = resolveAdaptiveBuildTimeoutMs({ phase: 'app' });
  assert.ok(appDef.timeoutMs >= 1_800_000, 'Default portfolio app timeout must be >= 30 min');

  // 3b. Active streaming build survives past idleTimeoutMs because stdout heartbeats extend deadline
  const activeRun = await spawnAsync(
    process.execPath,
    ['-e', 'console.log("start"); let i=0; const t=setInterval(()=>{ console.log("compiling module "+(++i)); if(i>=8){ clearInterval(t); process.exit(0); } }, 150);'],
    { timeoutMs: 900, idleTimeoutMs: 900, maxTimeoutMs: 8000 }
  );
  assert.equal(activeRun.status, 0, 'Actively outputting build must complete cleanly without premature timeout');
  assert.equal(activeRun.timedOut, false);
  assert.equal(activeRun.extendedByActivity, true);

  // 3c. Truly hung silent process is still cleanly terminated after idleTimeoutMs
  const hungRun = await spawnAsync(
    process.execPath,
    ['-e', 'setTimeout(()=>{}, 10000);'],
    { timeoutMs: 450, idleTimeoutMs: 450, maxTimeoutMs: 4000 }
  );
  assert.equal(hungRun.timedOut, true);
  assert.equal(hungRun.status, 124);
});

test('v7-4 (Req 4): CVE ID Breakdown is emitted in both GFM-valid Markdown reports and zero-dependency real .xlsx Excel workbooks', () => {
  const tmpDir = makeTmpDir('foss-v7-excel-');
  try {
    // 4a. HUMAN_REVIEW_REPORT.md includes explicit CVE ID Breakdown table
    initSession(tmpDir, { ecosystem: 'java-maven', repoUrl: 'https://git.internal/bank/payments-api.git', branch: 'main' });
    registerCve(tmpDir, {
      cveId: 'CVE-2023-1001',
      packageKey: 'commons-collections:commons-collections',
      installedVersion: '3.2.2',
      targetVersion: null,
      track: TRACKS.DEAD_DEPENDENCY_REMOVAL,
      severity: 'HIGH',
      phase: 'EVIDENCE_READY'
    });
    registerCve(tmpDir, {
      cveId: 'CVE-2022-1471',
      packageKey: 'org.yaml:snakeyaml',
      installedVersion: '1.33',
      targetVersion: '2.2',
      track: TRACKS.MAJOR_UPGRADE_DEEP_DIVE,
      severity: 'CRITICAL',
      phase: 'IMPACT_ASSESSED'
    });
    writeEvidenceBundle(tmpDir, 'CVE-2023-1001', { packageKey: 'commons-collections:commons-collections', installedVersion: '3.2.2', track: TRACKS.DEAD_DEPENDENCY_REMOVAL, status: 'EVIDENCE_READY' });
    writeEvidenceBundle(tmpDir, 'CVE-2022-1471', { packageKey: 'org.yaml:snakeyaml', installedVersion: '1.33', targetVersion: '2.2', track: TRACKS.MAJOR_UPGRADE_DEEP_DIVE, status: 'IMPACT_ASSESSED' });
    const rev = writeHumanReviewReport(tmpDir, { buildStatus: 'BUILD_PASSED', buildEvidence: { verified: true, exitCode: 0 } });
    const revMd = fs.readFileSync(rev.reportPath, 'utf8');
    assert.ok(revMd.includes('## CVE ID Breakdown (Complete Inventory)'));
    assert.ok(revMd.includes('`CVE-2023-1001`') && revMd.includes('`CVE-2022-1471`'));
    assert.equal(validateMarkdownFormat(revMd).valid, true);

    // 4b. Per-Repo Excel .xlsx workbook is valid OOXML ZIP with all 7 sheets (incl. quick-wins-external & track-D-external) & CVE IDs
    const xlsxPath = path.join(tmpDir, 'payments-api-cve-breakdown.xlsx');
    const xlRes = exportRepoCveBreakdownExcel(xlsxPath, {
      repoSlug: 'bank-payments-api',
      gitRepoUrl: 'https://git.internal/bank/payments-api.git',
      ecosystem: 'java-maven',
      tiers: {
        tier1: { buildStatus: 'BUILD_PASSED' },
        tier2: { buildStatus: 'BUILD_PASSED' },
        tier3: { buildStatus: 'BUILD_PASSED' }
      },
      findings: [
        { cveId: 'CVE-2023-1001', packageKey: 'commons-collections:commons-collections', installedVersion: '3.2.2', track: TRACKS.DEAD_DEPENDENCY_REMOVAL, severity: 'HIGH', cleared: true },
        { cveId: 'CVE-2022-1471', packageKey: 'org.yaml:snakeyaml', installedVersion: '1.33', targetVersion: '2.2', track: TRACKS.MAJOR_UPGRADE_DEEP_DIVE, severity: 'CRITICAL', kev: true, cleared: false },
        { cveId: 'CVE-2020-9999', packageKey: 'commons-httpclient:commons-httpclient', installedVersion: '3.1', track: TRACKS.NO_FIX_REMEDIATION_PLAN, severity: 'HIGH', cleared: false }
      ]
    });
    assert.equal(xlRes.sheetNames.length, 7);
    assert.ok(xlRes.sheetNames.includes('quick-wins-external'));
    assert.ok(xlRes.sheetNames.includes('track-D-external'));
    const zipEntries = inspectXlsxZipEntries(xlsxPath);
    assert.ok(zipEntries['[Content_Types].xml'], 'XLSX must contain [Content_Types].xml');
    assert.ok(zipEntries['xl/workbook.xml'].includes('CVE ID Breakdown'));
    assert.ok(zipEntries['xl/worksheets/sheet2.xml'].includes('CVE-2022-1471'));
    assert.ok(zipEntries['xl/worksheets/sheet2.xml'].includes('CVE-2020-9999'));
    assert.ok(zipEntries['xl/worksheets/sheet2.xml'].includes('autoFilter'));
    assert.ok(zipEntries['xl/worksheets/sheet2.xml'].includes('state="frozen"'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('v7-5 & v7-6 (Req 5 & 6): 3-Tier PR-Ready packages under /workspace/{repoSlug}, Tier 2=T1+T2, Tier 3=T1+T3 (NO T2!), outside reports, separate build logs, richly commented tests & extreme compression + cleanup', async () => {
  const wsRoot = makeTmpDir('foss-v7-workspace-');
  try {
    const repoUrl = 'https://github.com/hkbank/remittance-core.git';
    const findings = [
      {
        cveId: 'CVE-2023-1111',
        packageKey: 'commons-collections:commons-collections',
        installedVersion: '3.2.2',
        track: TRACKS.DEAD_DEPENDENCY_REMOVAL,
        severity: 'HIGH',
        cleared: true,
        prReady: true
      },
      {
        cveId: 'CVE-2022-42889',
        packageKey: 'org.apache.commons:commons-text',
        installedVersion: '1.9',
        targetVersion: '1.10.0',
        track: TRACKS.MINOR_OR_PATCH_UPGRADE,
        severity: 'CRITICAL',
        kev: true,
        cleared: true,
        prReady: true
      },
      {
        cveId: 'CVE-2022-1471',
        packageKey: 'org.yaml:snakeyaml',
        installedVersion: '1.33',
        targetVersion: '2.2',
        track: TRACKS.MAJOR_UPGRADE_DEEP_DIVE,
        severity: 'CRITICAL',
        kev: true,
        cwe: 'CWE-502',
        cleared: false
      },
      {
        cveId: 'CVE-2012-5783',
        packageKey: 'commons-httpclient:commons-httpclient',
        installedVersion: '3.1',
        track: TRACKS.NO_FIX_REMEDIATION_PLAN,
        severity: 'HIGH',
        cwe: 'CWE-295',
        cleared: false
      }
    ];

    const baseFiles = {
      'pom.xml': '<project><!-- baseline --></project>\n',
      'src/main/java/YamlLoader.java': 'new Yaml(new Constructor(Map.class));\n',
      'src/main/java/HttpLegacy.java': 'new HttpClient();\n'
    };
    const tier1Files = {
      'pom.xml': '<project><!-- tier-1: commons-collections removed, commons-text 1.10.0 --></project>\n'
    };
    const tier2Files = {
      'src/main/java/YamlLoader.java': 'new Yaml(new Constructor(Map.class, new LoaderOptions()));\n'
    };
    const tier3Files = {
      'src/main/java/HttpLegacy.java': '// tier-3 seam prep for commons-httpclient removal\nnew HttpClient();\n'
    };

    const synthContextTrackD = {
      callSiteCodeSlices: [
        {
          file: 'src/main/java/YamlLoader.java',
          line: 1,
          enclosingMethod: 'YamlLoader.load',
          exactCallText: 'new Yaml(new Constructor(Map.class))',
          surroundingCodeWithLines: '>>> L   1 | new Yaml(new Constructor(Map.class));'
        }
      ],
      majorUpgradeFailureModes: analyzeMajorUpgradeFailureModes({
        packageKey: 'org.yaml:snakeyaml',
        installedVersion: '1.33',
        targetVersion: '2.2',
        cveId: 'CVE-2022-1471',
        cweId: 'CWE-502'
      }),
      retiredMethodImpacts: detectRetiredOrChangedMethodImpacts({
        packageKey: 'org.yaml:snakeyaml',
        installedVersion: '1.33',
        targetVersion: '2.2'
      }),
      confluenceArchitectureContext: {
        confluencePages: [{ title: 'Remittance Core Arch', url: 'https://confluence.internal/remit', excerpt: 'Zero downtime YAML FX parsing' }],
        sdlcDirectives: ['Require QA parity sign-off for Track D']
      }
    };

    // First run uncompressed to verify EVERY folder, outside report, tier inheritance rule, build log & richly commented test!
    const unpacked = await buildTieredPrPackagesForRepo({
      repoUrl,
      ecosystem: 'java-maven',
      workspaceOutputRoot: wsRoot,
      findings,
      baseFiles,
      tier1Files,
      tier2Files,
      tier3Files,
      tier1Tests: { 'QuickWinParityTest.java': 'class QuickWinParityTest { @Test void ok() { assertEquals("200", loadStatus()); } }' },
      tier2Tests: { 'SnakeYaml2MajorTest.java': 'class SnakeYaml2MajorTest { @Test void safeCtor() { Map<?,?> parsed = new YamlLoader().load("rate: 7.81"); assertEquals(7.81, parsed.get("rate")); } }' },
      tier3Tests: { 'HttpClientSeamTest.java': 'class HttpClientSeamTest { @Test void wireContract() { String resp = new HttpLegacy().fetchQuote("HKD"); assertNotNull(resp); } }' },
      tier1BuildProbe: async () => ({ passed: true, exitCode: 0, command: 'mvn test (tier-1)', output: 'TIER 1 GREEN' }),
      tier2BuildProbe: async () => ({ passed: true, exitCode: 0, command: 'mvn test (tier-2)', output: 'TIER 2 GREEN WITH SNAKEYAML 2.2' }),
      tier3BuildProbe: async () => ({ passed: true, exitCode: 0, command: 'mvn test (tier-3)', output: 'TIER 3 GREEN WITHOUT TIER 2' }),
      testSynthesisContextByCve: { 'CVE-2022-1471': synthContextTrackD },
      sdlcContext: synthContextTrackD.confluenceArchitectureContext,
      compress: false
    });

    const outDir = unpacked.workspaceOutputDir;
    assert.ok(outDir.startsWith(wsRoot), 'Output must live under <workspaceRoot>/{repoSlug}');
    assert.ok(fs.existsSync(path.join(outDir, 'REPO_TIERED_REMEDIATION_GUIDE.md')));
    assert.ok(fs.existsSync(path.join(outDir, `${unpacked.repoSlug}-cve-breakdown.xlsx`)));

    // Reports & separate build logs live OUTSIDE pr-package/ at each tier folder level
    const t1ReportPath = path.join(outDir, 'tier-1-quick-wins', 'TIER_1_QUICK_WINS_REPORT.md');
    const t2ReportPath = path.join(outDir, 'tier-2-track-d-major', 'TIER_2_TRACK_D_MAJOR_REPORT.md');
    const t3ReportPath = path.join(outDir, 'tier-3-track-e-nofix-eol', 'TIER_3_TRACK_E_NOFIX_EOL_REPORT.md');
    assert.ok(fs.existsSync(t1ReportPath) && fs.existsSync(path.join(outDir, 'tier-1-quick-wins', 'tier-1-build.log')));
    assert.ok(fs.existsSync(t2ReportPath) && fs.existsSync(path.join(outDir, 'tier-2-track-d-major', 'tier-2-build.log')));
    assert.ok(fs.existsSync(t3ReportPath) && fs.existsSync(path.join(outDir, 'tier-3-track-e-nofix-eol', 'tier-3-build.log')));

    // Verify separate isolated build log contents
    assert.ok(fs.readFileSync(path.join(outDir, 'tier-1-quick-wins', 'tier-1-build.log'), 'utf8').includes('TIER 1 GREEN'));
    assert.ok(fs.readFileSync(path.join(outDir, 'tier-2-track-d-major', 'tier-2-build.log'), 'utf8').includes('TIER 2 GREEN'));
    assert.ok(fs.readFileSync(path.join(outDir, 'tier-3-track-e-nofix-eol', 'tier-3-build.log'), 'utf8').includes('TIER 3 GREEN'));

    // Verify exact Tier Inheritance Semantics:
    // Tier 1 has ONLY pom.xml
    assert.ok(fs.existsSync(path.join(outDir, 'tier-1-quick-wins', 'pr-package', 'modified-files', 'pom.xml')));
    assert.equal(fs.existsSync(path.join(outDir, 'tier-1-quick-wins', 'pr-package', 'modified-files', 'src', 'main', 'java', 'YamlLoader.java')), false);
    // Tier 2 has ALL Tier 1 fixes (pom.xml) + Tier 2 major fix (YamlLoader.java)
    assert.ok(fs.existsSync(path.join(outDir, 'tier-2-track-d-major', 'pr-package', 'modified-files', 'pom.xml')));
    assert.ok(fs.existsSync(path.join(outDir, 'tier-2-track-d-major', 'pr-package', 'modified-files', 'src', 'main', 'java', 'YamlLoader.java')));
    // Tier 3 has ALL Tier 1 fixes (pom.xml) + Tier 3 (HttpLegacy.java) AND STRICTLY EXCLUDES Tier 2 (YamlLoader.java)!
    assert.ok(fs.existsSync(path.join(outDir, 'tier-3-track-e-nofix-eol', 'pr-package', 'modified-files', 'pom.xml')));
    assert.ok(fs.existsSync(path.join(outDir, 'tier-3-track-e-nofix-eol', 'pr-package', 'modified-files', 'src', 'main', 'java', 'HttpLegacy.java')));
    assert.equal(
      fs.existsSync(path.join(outDir, 'tier-3-track-e-nofix-eol', 'pr-package', 'modified-files', 'src', 'main', 'java', 'YamlLoader.java')),
      false,
      'Tier 3 MUST NOT include Tier 2 major upgrade files!'
    );

    // Verify Tier 1 detail table columns, Tier 2 call-site/failure-mode/retired-method/Confluence structured tables, Tier 3 remove/replace table & Repo Guide table
    const t1Md = fs.readFileSync(t1ReportPath, 'utf8');
    const t2Md = fs.readFileSync(t2ReportPath, 'utf8');
    const t3Md = fs.readFileSync(t3ReportPath, 'utf8');
    const guideMd = fs.readFileSync(path.join(outDir, 'REPO_TIERED_REMEDIATION_GUIDE.md'), 'utf8');
    assert.ok(t1Md.includes('| Fully Qualified Package Name | Type | Upgrade | Change (From -> To) |'));
    assert.ok(t1Md.includes('Structured Change Explanation & Rationale'));
    assert.ok(t1Md.includes('`org.apache.commons:commons-text`') && t1Md.includes('`1.9 -> 1.10.0`'));
    assert.ok(t2Md.includes('Structured Code, Call-Site & Retired-Method Change Explanation Table'));
    assert.ok(t2Md.includes('Remittance Core Arch') && t2Md.includes('LoaderOptions') && t2Md.includes('>>> L   1'));
    assert.ok(t3Md.includes('Structured Remove-or-Replace Change Explanation Table'));
    assert.ok(t3Md.includes('Remove vs. Replace Assessment') && t3Md.includes('Excludes Tier 2'));
    assert.ok(guideMd.includes('Recommended Execution & Change Rollout Sequence'));
    assert.equal(validateMarkdownFormat(t1Md).valid, true);
    assert.equal(validateMarkdownFormat(t2Md).valid, true);
    assert.equal(validateMarkdownFormat(t3Md).valid, true);
    assert.equal(validateMarkdownFormat(guideMd).valid, true);

    // Verify structurally organized tests in each tier have rich structured developer comments passing GR-010v2 comment audit
    for (const [tierFolder, testRel] of [
      ['tier-1-quick-wins/pr-package/tests/tier-1-quick-wins', 'QuickWinParityTest.java'],
      ['tier-2-track-d-major/pr-package/tests/tier-2-track-d-major', 'SnakeYaml2MajorTest.java'],
      ['tier-3-track-e-nofix-eol/pr-package/tests/tier-3-track-e-nofix-eol', 'HttpClientSeamTest.java']
    ]) {
      const testCode = fs.readFileSync(path.join(outDir, tierFolder, testRel), 'utf8');
      const commentAudit = auditStructuredTestComments(testCode, { file: testRel });
      assert.equal(commentAudit.passed, true, `Organized test ${testRel} must carry rich structured developer comments`);
    }

    // Verify Extreme Compression + Original Directory Removal to save space (NO archive.sha256 sidecar written!)
    const comp = compressRepoBundleExtreme(outDir, { removeOriginal: true });
    assert.ok(fs.existsSync(comp.archivePath), 'Compressed archive must exist');
    assert.equal(comp.checksumPath, null, 'No archive.sha256 sidecar file should be written');
    assert.equal(fs.existsSync(path.join(wsRoot, `${unpacked.repoSlug}.archive.sha256`)), false, 'archive.sha256 sidecar MUST NOT exist on disk');
    assert.match(comp.archiveSha256, /^[a-f0-9]{64}$/, 'In-memory archive SHA-256 digest must still be returned');
    assert.equal(comp.originalRemoved, true, 'Original uncompressed output folder MUST be removed after verified compression');
    assert.equal(fs.existsSync(outDir), false, 'Uncompressed repo directory must no longer exist on disk');
    assert.ok(comp.compressedBytes < comp.originalBytes, 'Extreme compression must reduce footprint');

    // Verify CLI `tiered-package` end-to-end
    const payloadPath = path.join(wsRoot, 'cli-payload.json');
    fs.writeFileSync(
      payloadPath,
      JSON.stringify({ repoSlug: 'cli-demo-repo', ecosystem: 'node-npm', findings: [findings[1]], baseFiles: { 'package.json': '{}' }, tier1Files: { 'package.json': '{"v":2}' } }),
      'utf8'
    );
    const cliRes = spawnSync(
      process.execPath,
      [path.resolve('harness/cli.mjs'), 'tiered-package', '--payload', payloadPath, '--workspace-root', wsRoot],
      { encoding: 'utf8' }
    );
    assert.equal(cliRes.status, 0, cliRes.stderr);
    const cliOut = JSON.parse(cliRes.stdout);
    assert.equal(cliOut.compression.originalRemoved, true);
    assert.ok(fs.existsSync(cliOut.compression.archivePath));
  } finally {
    fs.rmSync(wsRoot, { recursive: true, force: true });
  }
});

test('v7-7 (Req 7): Senior-oriented, data-centric Executive Summary emits KPI Scorecard, trends, CVE ID Breakdown & EXECUTIVE_CVE_BREAKDOWN.xlsx', () => {
  const outDir = makeTmpDir('foss-v7-exec-');
  try {
    const appResults = [
      {
        repoUrl: 'https://git.internal/bank/payments-api.git',
        appName: 'payments-api',
        ecosystem: 'java-maven',
        status: 'COMPLETED',
        buildStatus: 'BUILD_PASSED',
        buildVerified: true,
        durationMs: 1200,
        cves: [
          { cveId: 'CVE-2022-42889', packageKey: 'org.apache.commons:commons-text', installedVersion: '1.9', targetVersion: '1.10.0', severity: 'CRITICAL', kev: true, track: TRACKS.MINOR_OR_PATCH_UPGRADE, status: 'EVIDENCE_READY', cleared: true, prReady: true },
          { cveId: 'CVE-2022-1471', packageKey: 'org.yaml:snakeyaml', installedVersion: '1.33', targetVersion: '2.2', severity: 'CRITICAL', kev: true, ssvcDecision: 'ACT', track: TRACKS.MAJOR_UPGRADE_DEEP_DIVE, status: 'IMPACT_ASSESSED', cleared: false, prReady: false }
        ]
      },
      {
        repoUrl: 'https://git.internal/bank/wealth-portal.git',
        appName: 'wealth-portal',
        ecosystem: 'node-npm',
        status: 'COMPLETED',
        buildStatus: 'BUILD_PASSED',
        buildVerified: true,
        durationMs: 800,
        cves: [
          { cveId: 'CVE-2023-26136', packageKey: 'tough-cookie', installedVersion: '4.1.2', targetVersion: '4.1.3', severity: 'MEDIUM', track: TRACKS.MINOR_OR_PATCH_UPGRADE, status: 'EVIDENCE_READY', cleared: true, prReady: true },
          { cveId: 'CVE-2019-10744', packageKey: 'url-regex', installedVersion: '5.0.0', severity: 'HIGH', track: TRACKS.NO_FIX_REMEDIATION_PLAN, status: 'PROPOSAL_READY', cleared: false, prReady: false }
        ]
      }
    ];

    const metrics1 = aggregatePortfolioResults(appResults, { runId: 'run-day-1', concurrency: 4, durationMs: 2000 });
    writeExecutivePortfolioSummary(outDir, metrics1);

    // Simulate Day 2 progress so multi-run trend is recorded
    appResults[0].cves[1].cleared = true;
    appResults[0].cves[1].status = 'EVIDENCE_READY';
    const metrics2 = aggregatePortfolioResults(appResults, { runId: 'run-day-2', concurrency: 4, durationMs: 1800 });
    const out2 = writeExecutivePortfolioSummary(outDir, metrics2);

    const execMd = fs.readFileSync(out2.executiveSummaryPath, 'utf8');
    assert.ok(execMd.includes('## Executive KPI Scorecard'), 'Executive summary must lead with data-driven KPI Scorecard');
    assert.ok(execMd.includes('3-Tier PR-Ready Delivery Split'), 'Executive summary must highlight 3-Tier delivery split');
    assert.ok(execMd.includes('Portfolio CVE ID Breakdown'), 'Executive summary must include concise CVE ID Breakdown');
    assert.ok(execMd.includes('EXECUTIVE_CVE_BREAKDOWN.xlsx'), 'Executive summary must link Excel workbook');
    assert.ok(execMd.includes('xychart-beta'), 'Executive summary must include burn-down trend chart');
    assert.equal(validateMarkdownFormat(execMd).valid, true, 'Executive summary must be valid GFM');

    assert.ok(fs.existsSync(out2.executiveExcelPath), 'EXECUTIVE_CVE_BREAKDOWN.xlsx must be emitted');
    assert.ok(fs.existsSync(out2.archivedExecutiveExcelPath), 'Archived EXECUTIVE_CVE_BREAKDOWN.xlsx must exist');
    const xlEntries = inspectXlsxZipEntries(out2.executiveExcelPath);
    assert.ok(xlEntries['xl/workbook.xml'].includes('Executive Summary'));
    assert.ok(xlEntries['xl/workbook.xml'].includes('CVE ID Breakdown'));
    assert.ok(xlEntries['xl/worksheets/sheet2.xml'].includes('CVE-2022-42889'));
    assert.ok(xlEntries['xl/worksheets/sheet2.xml'].includes('CVE-2019-10744'));
  } finally {
    fs.rmSync(outDir, { recursive: true, force: true });
  }
});

test('v7-8 (Principles & Inferential-Computational ROI Alignment): 0-token Tier-2 codemod first, STOP-003 fail-closed builds, GR-002/005 fence, async compression, modelRouting & spec sync', async () => {
  const tmpRoot = makeTmpDir('foss-v7-align-');
  const repoDir = path.join(tmpRoot, 'repo');
  const wsRoot = path.join(tmpRoot, 'workspace');
  try {
    // 1. Setup repo with SnakeYAML 1.x retired SafeConstructor() that built-in 0-token Tier-0.5 codemod solves!
    fs.mkdirSync(path.join(repoDir, 'src', 'main', 'java', 'com', 'bank'), { recursive: true });
    const javaRel = 'src/main/java/com/bank/YamlService.java';
    fs.writeFileSync(
      path.join(repoDir, javaRel),
      [
        'package com.bank;',
        'import org.yaml.snakeyaml.Yaml;',
        'import org.yaml.snakeyaml.constructor.SafeConstructor;',
        'public class YamlService {',
        '  public Object parse(String s) { return new Yaml(new SafeConstructor()).load(s); }',
        '}'
      ].join('\n'),
      'utf8'
    );

    // 2. Verify Track D packet carries modelRouting, staticPrefixHash & estimatedTokens (KV-cache & ROI cascade)
    const pktA = buildTrackDRemediationPacket({
      repoDir,
      finding: { cveId: 'CVE-2022-1471', packageKey: 'org.yaml:snakeyaml', installedVersion: '1.33', targetVersion: '2.2', ecosystem: 'java-maven' }
    });
    const pktB = buildTrackDRemediationPacket({
      repoDir,
      finding: { cveId: 'CVE-2024-9999', packageKey: 'org.other:lib', installedVersion: '1.0', targetVersion: '2.0', ecosystem: 'node-npm' },
      passNumber: 2
    });
    assert.equal(pktA.modelRouting.tier, 'TIER_2_MID');
    assert.equal(pktB.modelRouting.tier, 'TIER_3_FRONTIER', 'Pass >= 2 must escalate to Tier 3 Frontier');
    assert.equal(pktA.staticPrefixHash, pktB.staticPrefixHash, 'Zone 1 staticPrefixHash must be identical for KV-cache hits');
    assert.ok(pktA.estimatedTokens > 0);

    // 3. Computation First -> Tier-0.5 codemod solves SnakeYAML at 0 LLM tokens, skipping redundant LLM call!
    let llmCalls = 0;
    const pkgOut = await buildTieredPrPackagesForRepo({
      repoUrl: 'https://git.internal/bank/yaml-svc.git',
      repoDir,
      ecosystem: 'java-maven',
      workspaceOutputRoot: wsRoot,
      findings: [
        { cveId: 'CVE-2022-1471', packageKey: 'org.yaml:snakeyaml', installedVersion: '1.33', targetVersion: '2.2', severity: 'CRITICAL', track: TRACKS.MAJOR_UPGRADE_DEEP_DIVE }
      ],
      trackDRemediatorCallback: async () => {
        llmCalls += 1;
        return { modifiedFiles: { 'src/test/Evil.java': 'blocked' } };
      },
      compress: false
    });

    assert.equal(pkgOut.tiers.tier2.automationSummary.deterministicCodemodMatches, 1, '0-token Tier-0.5 codemod must match first');
    assert.equal(llmCalls, 0, 'Must NOT burn LLM tokens when 0-token codemod handles the retired constructor');
    assert.equal(pkgOut.tiers.tier2.buildStatus, 'BUILD_NOT_EXECUTED_UNVERIFIED', 'STOP-003: non-empty tier with no build probe must fail closed');
    assert.equal(pkgOut.tiers.tier2.buildPassed, false);
    assert.equal(pkgOut.tiers.tier2.testSynthesisStatus, 'TEST_SYNTHESIS_PENDING_LLM', 'Principle #10: never pretend static templates exist');
    const modJava = fs.readFileSync(
      path.join(pkgOut.workspaceOutputDir, 'tier-2-track-d-major', 'pr-package', 'modified-files', javaRel),
      'utf8'
    );
    assert.ok(modJava.includes('new SafeConstructor(new LoaderOptions())'), '0-token codemod output must be materialized in Tier 2 PR package');

    // 4. Async non-blocking extreme compression verifies archive + removes uncompressed dir (no archive.sha256 sidecar!)
    const asyncComp = await compressRepoBundleExtremeAsync(pkgOut.workspaceOutputDir, { removeOriginal: true, preferNative: false });
    assert.equal(asyncComp.originalRemoved, true);
    assert.ok(fs.existsSync(asyncComp.archivePath));
    assert.equal(asyncComp.checksumPath, null);
    assert.match(asyncComp.archiveSha256, /^[a-f0-9]{64}$/);

    // 5. Dynamic OODA loop propagates updatedTargetVersions cleanly on pivot recovery
    const oodaRepo = path.join(tmpRoot, 'ooda-repo');
    fs.mkdirSync(oodaRepo, { recursive: true });
    fs.writeFileSync(path.join(oodaRepo, 'package.json'), '{"name":"x","dependencies":{"axios":"1.5.0"}}', 'utf8');
    const oodaRes = await runDynamicRemediationLoop({
      repoDir: oodaRepo,
      appName: 'ooda-app',
      ecosystem: 'node-npm',
      activeCves: [{ cveId: 'CVE-2023-45857', packageKey: 'axios', installedVersion: '1.5.0', targetVersion: '1.6.0' }],
      initialBuildResult: { passed: false, exitCode: 1, error: 'compat mismatch' },
      nexusVersionMap: { axios: { availableVersions: ['1.6.0', '1.7.9'], quarantinedVersions: [] } },
      architectCallback: async () => ({
        pivot: DYNAMIC_PIVOTS.PIVOT_COMPANION_ALIGNMENT,
        changes: [{ cveId: 'CVE-2023-45857', packageKey: 'axios', targetVersion: '1.7.9' }],
        rationale: 'Use 1.7.9'
      }),
      buildProbe: async ({ action }) => ({ passed: action === DYNAMIC_PIVOTS.PIVOT_COMPANION_ALIGNMENT, exitCode: 0, output: 'OK' })
    });
    assert.equal(oodaRes.recovered, true);
    assert.equal(oodaRes.updatedTargetVersions['CVE-2023-45857'], '1.7.9');

    // 6. Spec, Architecture Principles (#11-#14), Agent Prompt & Skill Byte-Cap Sync Verification
    const archMd = fs.readFileSync(path.resolve('docs/ARCHITECTURE.md'), 'utf8');
    assert.ok(archMd.includes('11. **Separation of Inferential vs. Computational'));
    assert.ok(archMd.includes('12. **Runtime Feedback-Aware Dynamic OODA'));
    assert.ok(archMd.includes('13. **3-Tier Isolated PR-Ready Delivery'));
    assert.ok(archMd.includes('14. **P0 Supply-Chain Defense-in-Depth'));
    assert.equal(validateMarkdownFormat(archMd).valid, true);

    const v7SpecPath = path.resolve('docs/superpowers/specs/2026-12-22-v7-tiered-pr-delivery-dynamic-ooda-spec.md');
    assert.ok(fs.existsSync(v7SpecPath), 'v7.0 consolidated spec must exist');
    assert.equal(validateMarkdownFormat(fs.readFileSync(v7SpecPath, 'utf8')).valid, true);

    const archAgent = fs.readFileSync(path.resolve('.opencode/agents/foss-remediation-architect.md'), 'utf8');
    assert.ok(archAgent.includes('PIVOT_EXTEND_BUILD_TIMEOUT'));
    assert.ok(archAgent.includes('FIXING_TIER_PRIORITY'));
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});
