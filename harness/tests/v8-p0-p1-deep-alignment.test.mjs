import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';

import {
  discoverInternalRegistryUrls,
  finalizeExternalFixWithAllNexusDoubleCheck,
  queryExternalPublicRegistryFix,
  queryNexusAvailableVersions,
  reconcileFixWithNexus,
  verifyVersionAcrossAllInternalNexus
} from '../lib/nexus-registry.mjs';
import { loadSdlcContext } from '../lib/sdlc-context.mjs';
import { evaluateBeforeTool } from '../lib/policy-engine.mjs';
import { validateRecoveryHypothesis } from '../lib/build-failure-recovery.mjs';
import { validateStrategyPivotDirective } from '../lib/dynamic-remediation-loop.mjs';
import { initSession, PHASES, registerCve, sealBaselineFiles, TRACKS, transitionPhase } from '../lib/state-machine.mjs';
import { defaultAppWorker } from '../lib/portfolio-orchestrator.mjs';
import { buildTieredPrPackagesForRepo } from '../lib/tiered-pr-packager.mjs';
import { selectSafeOverrideMechanism, resolveEffectivePomChain } from '../lib/maven-bom-resolver.mjs';
import { createGenericAdapter } from '../lib/generic-adapter.mjs';
import { runDailyCyberOrgScan } from '../lib/cyber-core.mjs';
import { extractCveDetailsFromIqReport } from '../lib/sonatype-iq.mjs';
import { extractAllCvesFromIqReport } from '../lib/sonatype-iq-scanner.mjs';
import { openCyberLedger } from '../lib/ledger-store.mjs';
import * as mavenAdapter from '../../adapters/java-maven/adapter.mjs';
import * as pythonAdapter from '../../adapters/python-pip/adapter.mjs';
import * as dotnetAdapter from '../../adapters/dotnet-nuget/adapter.mjs';
import * as nodeAdapter from '../../adapters/node-npm/adapter.mjs';

function makeTmpDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function readZipEntryTexts(xlsxPath) {
  const buf = fs.readFileSync(xlsxPath);
  const entries = {};
  let offset = 0;
  while (offset + 30 < buf.length) {
    if (buf.readUInt32LE(offset) !== 0x04034b50) break;
    const compression = buf.readUInt16LE(offset + 8);
    const compSize = buf.readUInt32LE(offset + 18);
    const nameLen = buf.readUInt16LE(offset + 26);
    const extraLen = buf.readUInt16LE(offset + 28);
    const name = buf.subarray(offset + 30, offset + 30 + nameLen).toString('utf8');
    const dataStart = offset + 30 + nameLen + extraLen;
    const dataEnd = dataStart + compSize;
    const raw = buf.subarray(dataStart, dataEnd);
    entries[name] = compression === 8 ? zlib.inflateRawSync(raw).toString('utf8') : raw.toString('utf8');
    offset = dataEnd;
  }
  return entries;
}

test('p0-1: Strict record-only external fix blocks empty/404 Nexus leakage AND never fabricates external fix for unpatched EOL CVEs', async () => {
  // 1. Unpatched / EOL CVE (minFixFloor = null) MUST NOT fabricate an external fix version from Maven Central/npmjs!
  const unpatchedLookup = await queryExternalPublicRegistryFix({
    ecosystem: 'java-maven',
    packageKey: 'commons-httpclient:commons-httpclient',
    installedVersion: '3.0',
    minFixFloor: null,
    allowNetwork: true,
    fetchImpl: async () => ({
      ok: true,
      status: 200,
      text: async () => '<metadata><versioning><versions><version>3.0</version><version>3.1</version></versions></versioning></metadata>'
    })
  });
  assert.equal(unpatchedLookup.externalFixVersion, null, 'Must NEVER fabricate a newer still-vulnerable version when minFixFloor is null');
  assert.equal(unpatchedLookup.externalFixUrl, null);
  assert.equal(unpatchedLookup.source, 'no-confirmed-fix-floor');

  // 2. Empty internal Nexus (availableVersions: []) with NO internal IQ fix -> strictInternalOnly blocks applying external advisory version!
  const recEmpty = reconcileFixWithNexus({
    ecosystem: 'java-maven',
    packageKey: 'org.apache.commons:commons-text',
    installedVersion: '1.9',
    reliableFixedVersions: ['1.12.0'],
    internalFixedVersions: [],
    externalFixedVersions: ['1.12.0'],
    strictInternalOnly: true,
    nexusInfo: { queried: true, availableVersions: [], quarantinedVersions: [] },
    referenceDate: '2026-12-23'
  });
  assert.equal(recEmpty.selectedVersion, null, 'External-only version must NEVER become selectedVersion when internal Nexus is empty');
  assert.equal(recEmpty.status, 'RELIABLE_FIX_MISSING_IN_NEXUS');
  assert.equal(recEmpty.externalFixRecordOnly, true);
  assert.equal(recEmpty.externalFixVersion, '1.12.0');
  assert.equal(recEmpty.externalFixUrl, 'https://central.sonatype.com/artifact/org.apache.commons/commons-text/1.12.0');

  // 3. End-to-end defaultAppWorker with empty Nexus + external advisory only -> pom.xml stays untouched (RECORD-ONLY!)
  const repoDir = makeTmpDir('foss-p0-empty-nexus-');
  const originalPom = `<project><modelVersion>4.0.0</modelVersion><groupId>com.bank</groupId><artifactId>app</artifactId><version>1.0.0</version>
    <dependencies><dependency><groupId>org.apache.commons</groupId><artifactId>commons-text</artifactId><version>1.9</version></dependency></dependencies></project>`;
  fs.writeFileSync(path.join(repoDir, 'pom.xml'), originalPom, 'utf8');
  fs.mkdirSync(path.join(repoDir, 'src', 'main', 'java', 'com', 'bank'), { recursive: true });
  fs.writeFileSync(
    path.join(repoDir, 'src', 'main', 'java', 'com', 'bank', 'App.java'),
    'package com.bank; import org.apache.commons.text.StringSubstitutor; public class App { String f(String s) { return StringSubstitutor.createInterpolator().replace(s); } }\n',
    'utf8'
  );

  const res = await defaultAppWorker({
    repoUrl: 'https://github.internal/bank/empty-nexus-app.git',
    repoDir,
    appName: 'empty-nexus-app',
    rows: [
      {
        repoUrl: 'https://github.internal/bank/empty-nexus-app.git',
        cveId: 'CVE-2022-42889',
        packageKey: 'org.apache.commons:commons-text',
        installedVersion: '1.9',
        severity: 'CRITICAL'
      }
    ],
    advisoryMap: {
      'CVE-2022-42889': {
        cveId: 'CVE-2022-42889',
        packageKey: 'org.apache.commons:commons-text',
        fixedVersions: ['1.12.0'],
        references: ['https://nvd.nist.gov/vuln/detail/CVE-2022-42889']
      }
    },
    nexusVersionMap: {
      'org.apache.commons:commons-text': { availableVersions: [], quarantinedVersions: [] }
    },
    verifyBuild: false,
    applyQuickWins: true
  });

  const cve = res.cves[0];
  assert.equal(cve.targetVersion, null);
  assert.equal(cve.track, TRACKS.NO_FIX_REMEDIATION_PLAN);
  assert.equal(cve.externalFixRecordOnly, true);
  assert.equal(cve.externalFixVersion, '1.12.0');
  assert.equal(fs.readFileSync(path.join(repoDir, 'pom.xml'), 'utf8'), originalPom, 'pom.xml MUST stay untouched when Nexus has no internal fix');
});

test('p0-2: policy-engine closes apply_patch/TargetFile bypass, bare -Dmaven.test.skip, and enforces GR-005 <= 150 net lines across hooks & OODA/recovery fences', async () => {
  const repoDir = makeTmpDir('foss-p0-policy-');
  fs.mkdirSync(path.join(repoDir, 'src', 'test', 'java'), { recursive: true });
  fs.mkdirSync(path.join(repoDir, 'src', 'main', 'java'), { recursive: true });
  const sealedTest = path.join(repoDir, 'src', 'test', 'java', 'BaselineTest.java');
  const mainSrc = path.join(repoDir, 'src', 'main', 'java', 'Service.java');
  fs.writeFileSync(sealedTest, 'class BaselineTest {}\n', 'utf8');
  fs.writeFileSync(mainSrc, 'class Service {}\n', 'utf8');

  initSession(repoDir, { ecosystem: 'java-maven' });
  registerCve(repoDir, {
    cveId: 'CVE-2022-1471',
    packageKey: 'org.yaml:snakeyaml',
    installedVersion: '1.33',
    targetVersion: '2.2',
    track: TRACKS.MINOR_OR_PATCH_UPGRADE
  });
  transitionPhase(repoDir, 'CVE-2022-1471', PHASES.TRIAGED);
  sealBaselineFiles(repoDir, 'CVE-2022-1471', ['src/test/java/BaselineTest.java']);

  // 1. apply_patch targeting sealed baseline test via patchText MUST be blocked by GR-002!
  const patchSealed = evaluateBeforeTool({
    tool: 'apply_patch',
    args: { patchText: '*** Begin Patch\n*** Update File: src/test/java/BaselineTest.java\n@@\n-class BaselineTest {}\n+class BaselineTest { /* hacked */ }\n*** End Patch' },
    cwd: repoDir
  });
  assert.equal(patchSealed.allow, false);
  assert.equal(patchSealed.ruleId, 'GR-002');

  // 2. multi_replace_file_content targeting .env via capital-T TargetFile MUST be blocked by GR-004!
  const capTargetSecret = evaluateBeforeTool({
    tool: 'multi_replace_file_content',
    args: { TargetFile: path.join(repoDir, '.env'), ReplacementChunks: [{ ReplacementContent: 'API_KEY=leak' }] },
    cwd: repoDir
  });
  assert.equal(capTargetSecret.allow, false);
  assert.equal(capTargetSecret.ruleId, 'GR-004');

  // 3. Bare -Dmaven.test.skip (without =true) MUST be blocked by GR-003!
  const bareSkip = evaluateBeforeTool({
    tool: 'bash',
    args: { command: 'mvn test -Dmaven.test.skip' },
    cwd: repoDir
  });
  assert.equal(bareSkip.allow, false);
  assert.equal(bareSkip.ruleId, 'GR-003');

  // 4. Transition to BASELINE_LOCKED so GR-001 passes, then verify > 150 net lines edit MUST be blocked by GR-005
  // in policy-engine, build-failure-recovery, and dynamic-remediation-loop!
  transitionPhase(repoDir, 'CVE-2022-1471', PHASES.BASELINE_LOCKED);
  const hugeContent = Array.from({ length: 170 }, (_, i) => `int x${i} = ${i};`).join('\n');
  const hugeEdit = evaluateBeforeTool({
    tool: 'edit_file',
    args: { filePath: mainSrc, replacement: hugeContent },
    cwd: repoDir
  });
  assert.equal(hugeEdit.allow, false);
  assert.equal(hugeEdit.ruleId, 'GR-005');

  const hugeRec = validateRecoveryHypothesis({
    hypothesis: {
      action: 'SURGICAL_CALLSITE_FIX',
      rationale: 'big rewrite',
      fileEdits: [{ path: 'src/main/java/Service.java', target: 'a', replacement: hugeContent }]
    },
    packet: { verifiedCandidateMenu: {} }
  });
  assert.equal(hugeRec.valid, false);
  assert.ok(hugeRec.violations.some((v) => v.includes('150')));

  const hugePivot = validateStrategyPivotDirective({
    directive: {
      pivot: 'PIVOT_CODEMOD_OR_ADAPTER',
      rationale: 'big rewrite',
      fileEdits: [{ path: 'src/main/java/Service.java', target: 'a', replacement: hugeContent }]
    },
    packet: { verifiedCandidateMenu: {} }
  });
  assert.equal(hugePivot.valid, false);
  assert.ok(hugePivot.violations.some((v) => v.includes('150')));
});

test('p0-3: STOP-003 blocks static quarantine BUILD_PASSED fabrication, testless Python/Dotnet false passes & failed npm install; Dotnet emits ACI log', async () => {
  // 1. Python repo without tests/ MUST NOT claim testsPassed: true via syntax-only compileall!
  const pyDir = makeTmpDir('foss-p0-py-notest-');
  fs.writeFileSync(path.join(pyDir, 'requirements.txt'), 'requests==2.32.3\n', 'utf8');
  fs.writeFileSync(path.join(pyDir, 'app.py'), 'def ping():\n    return "ok"\n', 'utf8');
  const pyChar = await pythonAdapter.characterize(pyDir);
  assert.equal(pyChar.passed, false);
  assert.equal(pyChar.noTestsFound, true);
  const pyVer = await pythonAdapter.verify(pyDir);
  assert.equal(pyVer.testsPassed, false, 'compileall without pytest MUST NOT set testsPassed=true');
  assert.equal(pyVer.noTestsFound, true);

  // 2. Dotnet repo with 0 executed tests MUST NOT claim testsPassed: true AND must emit ACI logPath!
  const csDir = makeTmpDir('foss-p0-dotnet-notest-');
  fs.writeFileSync(path.join(csDir, 'App.csproj'), '<Project Sdk="Microsoft.NET.Sdk"></Project>', 'utf8');
  const dnRes = await dotnetAdapter.verify(csDir, {
    spawnImpl: async () => ({ status: 0, stdout: 'Build succeeded.\nNo test is available in App.dll.\n', stderr: '' })
  });
  assert.equal(dnRes.testsPassed, false, '0 executed .NET tests must NOT pass STOP-003');
  assert.equal(dnRes.testsExecuted, 0);
  assert.ok(dnRes.logPath && fs.existsSync(dnRes.logPath), 'Dotnet adapter must persist ACI log file');

  // 3. Node verify({ syncLockfile: true }) MUST abort immediately if npm install --ignore-scripts fails!
  const npmDir = makeTmpDir('foss-p0-npm-syncfail-');
  fs.writeFileSync(
    path.join(npmDir, 'package.json'),
    JSON.stringify({ name: 'sync-fail', scripts: { test: 'echo ok' } }),
    'utf8'
  );
  let testRunnerCalled = false;
  const npmVer = await nodeAdapter.verify(npmDir, {
    syncLockfile: true,
    runNpmImpl: async (_dir, args) => {
      if (args[0] === 'install') return { exitCode: 1, compactText: '403 Forbidden - Quarantined', digest: { logPath: null } };
      testRunnerCalled = true;
      return { exitCode: 0, compactText: 'PASS', digest: { logPath: null } };
    }
  });
  assert.equal(npmVer.testsPassed, false);
  assert.equal(npmVer.syncFailed, true);
  assert.equal(testRunnerCalled, false, 'Must NOT run npm test against stale node_modules when install failed');
});

test('p0-4: Object.entries(Map) fix populates real Tier 1 PR modified-files + changes.patch, SSVC + DSSE attestations, HUMAN_REVIEW_REPORT external fix & GR-010v2 blocks static/uncommented tiered tests', async () => {
  // 1. Real defaultAppWorker with emitTieredPrPackages=true populates modified-files/pom.xml + non-empty changes.patch + ssvcDecision + DSSE/CDXA!
  const repoDir = makeTmpDir('foss-p0-tier-map-');
  const wsOut = makeTmpDir('foss-p0-tier-ws-');
  fs.writeFileSync(
    path.join(repoDir, 'pom.xml'),
    `<project><modelVersion>4.0.0</modelVersion><groupId>com.bank</groupId><artifactId>remit</artifactId><version>1.0.0</version>
      <dependencies>
        <dependency><groupId>org.apache.commons</groupId><artifactId>commons-text</artifactId><version>1.9</version></dependency>
        <dependency><groupId>commons-httpclient</groupId><artifactId>commons-httpclient</artifactId><version>3.1</version></dependency>
      </dependencies></project>`,
    'utf8'
  );
  fs.mkdirSync(path.join(repoDir, 'src', 'main', 'java', 'com', 'bank'), { recursive: true });
  fs.writeFileSync(
    path.join(repoDir, 'src', 'main', 'java', 'com', 'bank', 'Remit.java'),
    `package com.bank;
import org.apache.commons.text.StringSubstitutor;
import org.apache.commons.httpclient.HttpClient;
public class Remit {
  String s(String v) { return StringSubstitutor.createInterpolator().replace(v); }
  HttpClient c() { return new HttpClient(); }
}
`,
    'utf8'
  );

  const res = await defaultAppWorker({
    repoUrl: 'https://github.internal/bank/remit.git',
    repoDir,
    appName: 'remit',
    rows: [
      { repoUrl: 'https://github.internal/bank/remit.git', cveId: 'CVE-2022-42889', packageKey: 'org.apache.commons:commons-text', installedVersion: '1.9', severity: 'CRITICAL' },
      { repoUrl: 'https://github.internal/bank/remit.git', cveId: 'CVE-2012-5783', packageKey: 'commons-httpclient:commons-httpclient', installedVersion: '3.1', severity: 'HIGH' }
    ],
    advisoryMap: {
      'CVE-2022-42889': { cveId: 'CVE-2022-42889', packageKey: 'org.apache.commons:commons-text', fixedVersions: ['1.10.0'], kev: true },
      'CVE-2012-5783': { cveId: 'CVE-2012-5783', packageKey: 'commons-httpclient:commons-httpclient', fixedVersions: ['4.5.14'], references: ['https://nvd.nist.gov/vuln/detail/CVE-2012-5783'] }
    },
    nexusVersionMap: {
      'org.apache.commons:commons-text': { availableVersions: ['1.9', '1.10.0'] },
      'commons-httpclient:commons-httpclient': { availableVersions: ['3.1'], quarantinedVersions: ['4.5.14'] }
    },
    verifyBuild: false,
    applyQuickWins: true,
    emitTieredPrPackages: true,
    workspaceOutputRoot: wsOut,
    compressTieredPackages: false,
    removeOriginalAfterCompress: false
  });

  // P0-8: Tier 1 PR package MUST contain modified-files/pom.xml AND non-empty changes.patch!
  const t1ModPom = path.join(res.tieredPrPackage.workspaceOutputDir, 'tier-1-quick-wins', 'pr-package', 'modified-files', 'pom.xml');
  const t1Patch = path.join(res.tieredPrPackage.workspaceOutputDir, 'tier-1-quick-wins', 'pr-package', 'changes.patch');
  assert.ok(fs.existsSync(t1ModPom), 'Tier 1 pr-package/modified-files/pom.xml must exist (Map iteration fix!)');
  assert.ok(fs.readFileSync(t1ModPom, 'utf8').includes('<version>1.10.0</version>'));
  assert.ok(fs.readFileSync(t1Patch, 'utf8').includes('+        <dependency><groupId>org.apache.commons</groupId><artifactId>commons-text</artifactId><version>1.10.0</version></dependency>') || fs.readFileSync(t1Patch, 'utf8').includes('1.10.0'));

  // Principle #13/#14: ssvcDecision computed, DSSE + CycloneDX 1.6 CDXA auto-emitted, HUMAN_REVIEW_REPORT & Excel show Record-Only!
  assert.ok(res.cves.every((c) => Boolean(c.ssvcDecision)), 'Every cveRecord must compute ssvcDecision');
  assert.ok(res.attestationSummary?.cyclonedxPath && fs.existsSync(res.attestationSummary.cyclonedxPath));
  assert.ok(res.attestationSummary?.dssePath && fs.existsSync(res.attestationSummary.dssePath));

  const humanMd = fs.readFileSync(res.reviewReportPath, 'utf8');
  assert.ok(humanMd.includes('External Fix (Record-Only — NOT Applied)'));
  assert.ok(humanMd.includes('4.5.14'));

  const xlsxEntries = readZipEntryTexts(res.tieredPrPackage.excelPath);
  const allSheetsXml = Object.entries(xlsxEntries).filter(([k]) => k.startsWith('xl/worksheets/')).map(([, v]) => v).join('\n');
  assert.ok(allSheetsXml.includes('External Fix Version (Record-Only)'));
  assert.ok(allSheetsXml.includes('External Fix URL (Record-Only)'));

  // 2. P0-6: tiered-pr-packager blocks static templates / tautologies AND reports authoredCommentsPassed=false truthfully!
  const pkgOut = await buildTieredPrPackagesForRepo({
    repoUrl: 'https://github.internal/bank/gr010-tier.git',
    ecosystem: 'java-maven',
    workspaceOutputRoot: makeTmpDir('foss-p0-gr010-ws-'),
    findings: [
      { cveId: 'CVE-2022-1471', packageKey: 'org.yaml:snakeyaml', installedVersion: '1.33', targetVersion: '2.2', track: TRACKS.MAJOR_UPGRADE_DEEP_DIVE, severity: 'CRITICAL' }
    ],
    tier2Tests: {
      'BadTemplateTest.java': '// Generated Major-Upgrade Confidence Test Scaffold\nclass BadTemplateTest { @Test void t() { assertTrue(true); } }'
    },
    compress: false
  });
  assert.equal(pkgOut.tiers.tier2.testSynthesisStatus, 'FAILED_GR010V2_STATIC_OR_TAUTOLOGY');
  assert.equal(pkgOut.tiers.tier2.testFiles.length, 0, 'Static template / tautology test must be rejected from pr-package/tests');
});

test('p0-5: Unresolved Level-1 corporate parent fails closed to Rank-1 DM; root UPDATE_VERSION syncs submodule DM; generic-adapter handles Cargo inline tables, regex-kv & transitive fail-closed', async () => {
  // 1. Unresolved Level-1 corporate parent -> BOM_FAMILY_IMPORT_OVERRIDE (NOT <properties>!)
  const corpPom = `<project><modelVersion>4.0.0</modelVersion>
    <parent><groupId>com.bank.platform</groupId><artifactId>corp-parent</artifactId><version>1.0.0</version><relativePath/></parent>
    <artifactId>svc</artifactId>
    <dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies>
  </project>`;
  const effModel = resolveEffectivePomChain(corpPom, { pomMap: {} });
  const ov = selectSafeOverrideMechanism({
    bomGraph: effModel,
    effectiveModel: effModel,
    childPackageKey: 'com.fasterxml.jackson.core:jackson-databind',
    components: [{ group: 'org.springframework.boot', name: 'spring-boot-starter-web', version: '3.2.5' }]
  });
  assert.equal(ov.recommendedOverrideMode, 'BOM_FAMILY_IMPORT_OVERRIDE', 'Unresolved Level-1 corporate parent MUST fail closed to Rank-1 child <dependencyManagement>');

  // 2. Root DIRECT_VERSION_UPDATE syncs intermediate submodule <dependencyManagement> pin!
  const reactorDir = makeTmpDir('foss-p0-reactor-');
  fs.writeFileSync(
    path.join(reactorDir, 'pom.xml'),
    `<project><modelVersion>4.0.0</modelVersion><groupId>com.bank</groupId><artifactId>root</artifactId><version>1.0.0</version><packaging>pom</packaging>
      <modules><module>sub-parent</module></modules>
      <dependencies><dependency><groupId>org.apache.commons</groupId><artifactId>commons-text</artifactId><version>1.9</version></dependency></dependencies></project>`,
    'utf8'
  );
  fs.mkdirSync(path.join(reactorDir, 'sub-parent'), { recursive: true });
  fs.writeFileSync(
    path.join(reactorDir, 'sub-parent', 'pom.xml'),
    `<project><modelVersion>4.0.0</modelVersion><parent><groupId>com.bank</groupId><artifactId>root</artifactId><version>1.0.0</version></parent><artifactId>sub-parent</artifactId>
      <dependencyManagement><dependencies><dependency><groupId>org.apache.commons</groupId><artifactId>commons-text</artifactId><version>1.9</version></dependency></dependencies></dependencyManagement></project>`,
    'utf8'
  );
  const rem = await mavenAdapter.remediate(reactorDir, {
    action: 'UPDATE_VERSION',
    packageKey: 'org.apache.commons:commons-text',
    targetVersion: '1.10.0'
  });
  assert.equal(rem.applied, true);
  assert.ok(fs.readFileSync(path.join(reactorDir, 'sub-parent', 'pom.xml'), 'utf8').includes('<version>1.10.0</version>'));

  // 3. Generic adapter: Cargo inline table update + regex-kv + codeExtensions + fail-closed transitive reachability
  const cargoDir = makeTmpDir('foss-p0-cargo-');
  fs.writeFileSync(
    path.join(cargoDir, 'Cargo.toml'),
    `[package]\nname = "demo"\nversion = "0.1.0"\n[dependencies]\nserde = { version = "1.0.100", features = ["derive"] }\n`,
    'utf8'
  );
  const cargoAdapter = createGenericAdapter('rust-cargo', {
    manifests: ['Cargo.toml'],
    manifestParser: 'cargo-toml',
    codeExtensions: ['.rs']
  });
  const cargoRem = await cargoAdapter.remediate(cargoDir, { action: 'UPDATE_VERSION', packageKey: 'serde', targetVersion: '1.0.210' });
  assert.equal(cargoRem.applied, true);
  assert.ok(fs.readFileSync(path.join(cargoDir, 'Cargo.toml'), 'utf8').includes('version = "1.0.210"'));

  const transReach = await cargoAdapter.reachability(
    cargoDir,
    { packageKey: 'serde', vulnerableSymbols: [] },
    { coConsumers: { serde: ['reqwest'] } }
  );
  assert.equal(transReach.status, 'POTENTIALLY_REACHABLE', 'Transitive dependency in generic adapter must fail closed');

  const kvDir = makeTmpDir('foss-p0-kv-');
  fs.writeFileSync(path.join(kvDir, 'deps.conf'), 'my-lib = "1.2.3"\n', 'utf8');
  const kvAdapter = createGenericAdapter('custom-kv', { manifests: ['deps.conf'], manifestParser: 'regex-kv', codeExtensions: ['.ext'] });
  const kvInv = await kvAdapter.inventory(kvDir);
  assert.equal(kvInv.components.length, 1);
  assert.equal(kvInv.components[0].version, '1.2.3');
});

test('p0-6: daily-run FALLBACK_OSV_DEGRADED backfills parent-managed Maven versions and queries live OSV batch when online', async () => {
  const repoDir = makeTmpDir('foss-p0-osv-degraded-');
  const dataDir = makeTmpDir('foss-p0-osv-data-');
  const workRoot = makeTmpDir('foss-p0-osv-work-');
  fs.writeFileSync(
    path.join(repoDir, 'pom.xml'),
    `<project><modelVersion>4.0.0</modelVersion>
      <parent><groupId>com.bank</groupId><artifactId>bank-parent</artifactId><version>1.0.0</version><relativePath/></parent>
      <artifactId>managed-app</artifactId>
      <dependencies><dependency><groupId>com.custom</groupId><artifactId>custom-lib</artifactId></dependency></dependencies>
    </project>`,
    'utf8'
  );
  fs.mkdirSync(path.join(repoDir, 'src', 'main', 'java', 'com', 'bank'), { recursive: true });
  fs.writeFileSync(path.join(repoDir, 'src', 'main', 'java', 'com', 'bank', 'A.java'), 'package com.bank; public class A {}\n', 'utf8');

  let osvBatchCalled = false;
  const res = await runDailyCyberOrgScan({
    apps: [{ applicationId: 'managed-app', appName: 'managed-app', repoUrl: 'https://github.internal/bank/managed-app.git' }],
    repoMap: { 'managed-app': repoDir },
    pomMap: {
      'com.bank:bank-parent@1.0.0': `<project><modelVersion>4.0.0</modelVersion><groupId>com.bank</groupId><artifactId>bank-parent</artifactId><version>1.0.0</version>
        <dependencyManagement><dependencies><dependency><groupId>com.custom</groupId><artifactId>custom-lib</artifactId><version>2.0.0</version></dependency></dependencies></dependencyManagement></project>`
    },
    advisoryFetchImpl: async (url) => {
      if (String(url).includes('api.osv.dev/v1/querybatch')) {
        osvBatchCalled = true;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            results: [{ vulns: [{ id: 'GHSA-1234', aliases: ['CVE-2026-99999'], affected: [{ ranges: [{ events: [{ fixed: '2.0.5' }] }] }] }] }]
          }),
          text: async () =>
            JSON.stringify({
              results: [{ vulns: [{ id: 'GHSA-1234', aliases: ['CVE-2026-99999'], affected: [{ ranges: [{ events: [{ fixed: '2.0.5' }] }] }] }] }]
            })
        };
      }
      return { ok: false, status: 404, text: async () => '' };
    },
    dataDir,
    workRoot,
    offline: false,
    verifyBuild: false,
    applyQuickWins: false,
    showProgress: false,
    enableWatchdog: false,
    snapshotDate: '2026-12-23'
  });

  assert.equal(osvBatchCalled, true, 'Online FALLBACK_OSV_DEGRADED must call live OSV querybatch');
  assert.ok(res.apps[0].cves.some((c) => c.cveId === 'CVE-2026-99999'), 'Managed Maven dep version must backfill & discover live OSV CVE');
});

test('p0-7: All-Internal-Nexus exhaustion auto-discovers Agent.md/pom.xml registries, avoids REST truncation, promotes direct-probe internal hits, respects cross-server quarantine & flags unreachable servers', async () => {
  // 1. Auto-discovery merges CLI + Agent.md multi-URL + pom.xml <repositories> + .npmrc while excluding public registries
  const repoDir = makeTmpDir('foss-p0-all-nexus-');
  fs.writeFileSync(
    path.join(repoDir, 'Agent.md'),
    `# Repo Config\n- nexus_urls: https://nexus-hk.internal/repository/maven-public, https://nexus-uk.internal/repository/maven-public\n`,
    'utf8'
  );
  fs.writeFileSync(
    path.join(repoDir, 'pom.xml'),
    `<project><modelVersion>4.0.0</modelVersion><artifactId>svc</artifactId>
      <repositories>
        <repository><id>central</id><url>https://repo1.maven.org/maven2</url></repository>
        <repository><id>corp-artifactory</id><url>https://artifactory-sg.internal/artifactory/libs-release</url></repository>
      </repositories>
    </project>`,
    'utf8'
  );
  fs.writeFileSync(
    path.join(repoDir, '.npmrc'),
    `registry=https://registry.npmjs.org/\n@corp:registry=https://nexus-npm.internal/repository/npm-group/\n`,
    'utf8'
  );
  const sdlcCtx = await loadSdlcContext(repoDir, { persist: false });
  assert.deepEqual(sdlcCtx.nexusUrls.sort(), [
    'https://nexus-hk.internal/repository/maven-public',
    'https://nexus-uk.internal/repository/maven-public'
  ]);
  const allInternal = discoverInternalRegistryUrls({
    repoDir,
    sdlcContext: sdlcCtx,
    nexusUrls: ['https://nexus-us.internal/repository/maven-public']
  });
  assert.ok(allInternal.includes('https://nexus-us.internal/repository/maven-public'));
  assert.ok(allInternal.includes('https://nexus-hk.internal/repository/maven-public'));
  assert.ok(allInternal.includes('https://nexus-uk.internal/repository/maven-public'));
  assert.ok(allInternal.includes('https://artifactory-sg.internal/artifactory/libs-release'));
  assert.ok(allInternal.includes('https://nexus-npm.internal/repository/npm-group'));
  assert.ok(!allInternal.some((u) => /repo1\.maven\.org|registry\.npmjs\.org/.test(u)), 'Public hosts MUST be excluded from internal Nexus list');

  // 2. Truncated Nexus REST pagination (>5 pages) MUST merge maven-metadata.xml so latest fix 2.18.2 is NOT lost!
  const truncInfo = await queryNexusAvailableVersions({
    ecosystem: 'java-maven',
    packageKey: 'com.fasterxml.jackson.core:jackson-databind',
    nexusUrls: ['https://nexus-trunc.internal/repository/maven-public'],
    fetchImpl: async (url) => {
      const u = String(url);
      if (u.includes('/service/rest/v1/search')) {
        return {
          ok: true,
          status: 200,
          text: async () =>
            JSON.stringify({
              items: [{ version: '2.10.0' }, { version: '2.11.0' }],
              continuationToken: 'page-next'
            })
        };
      }
      if (u.includes('maven-metadata.xml')) {
        return {
          ok: true,
          status: 200,
          text: async () =>
            '<metadata><versioning><versions><version>2.10.0</version><version>2.18.2</version></versions></versioning></metadata>'
        };
      }
      return { ok: false, status: 404, text: async () => '' };
    }
  });
  assert.ok(truncInfo.availableVersions.includes('2.18.2'), 'Truncated REST pagination MUST merge maven-metadata.xml versions');
  assert.equal(truncInfo.allInternalRegistriesVerified, true);

  // 3. Direct exact-version double-check promotes candidate back to INTERNAL when Server #2 actually hosts it!
  const missingRecon = reconcileFixWithNexus({
    ecosystem: 'java-maven',
    packageKey: 'com.vendor:shared-lib',
    installedVersion: '2.1.0',
    externalFixedVersions: ['2.1.5'],
    strictInternalOnly: true,
    nexusInfo: {
      queried: true,
      availableVersions: [],
      quarantinedVersions: [],
      configuredRegistries: ['https://nexus-hk.internal/repo', 'https://nexus-uk.internal/repo'],
      checkedRegistries: ['https://nexus-hk.internal/repo'],
      unreachableRegistries: ['https://nexus-uk.internal/repo'],
      allInternalRegistriesVerified: false
    }
  });
  assert.equal(missingRecon.selectedVersion, null);
  const promoted = await finalizeExternalFixWithAllNexusDoubleCheck({
    reconciliation: missingRecon,
    ecosystem: 'java-maven',
    packageKey: 'com.vendor:shared-lib',
    installedVersion: '2.1.0',
    nexusUrls: ['https://nexus-hk.internal/repo', 'https://nexus-uk.internal/repo'],
    allowExternalNetwork: true,
    fetchImpl: async (url) => {
      const u = String(url);
      if (u.includes('nexus-hk.internal')) return { ok: false, status: 404, text: async () => '' };
      if (u.includes('nexus-uk.internal') && u.includes('shared-lib-2.1.5.pom')) {
        return { ok: true, status: 200, text: async () => '<project/>' };
      }
      return { ok: false, status: 404, text: async () => '' };
    }
  });
  assert.equal(promoted.status, 'CONFIRMED_IN_INTERNAL_NEXUS_DIRECT_PROBE');
  assert.equal(promoted.selectedVersion, '2.1.5');
  assert.equal(promoted.externalFixRecordOnly, false);
  assert.equal(promoted.externalFixVersion, null);
  assert.equal(promoted.foundInternalRegistryUrl, 'https://nexus-uk.internal/repo');

  // 4. Cross-server fail-safe quarantine: Server #1 has 2.1.5 (200) while Server #2 quarantines it (403) -> MUST NOT promote!
  const quarProbe = await verifyVersionAcrossAllInternalNexus({
    ecosystem: 'java-maven',
    packageKey: 'com.vendor:shared-lib',
    version: '2.1.5',
    nexusUrls: ['https://nexus-a.internal/repo', 'https://nexus-b.internal/repo'],
    fetchImpl: async (url) => {
      const u = String(url);
      if (u.includes('nexus-a.internal') && u.includes('shared-lib-2.1.5.pom')) return { ok: true, status: 200, text: async () => '<project/>' };
      if (u.includes('nexus-b.internal')) return { ok: false, status: 403, text: async () => 'quarantined' };
      return { ok: false, status: 404, text: async () => '' };
    }
  });
  assert.equal(quarProbe.foundInInternal, false, 'Quarantine on ANY internal Nexus server MUST block promotion');
  assert.equal(quarProbe.quarantinedInInternal, true);
  assert.equal(quarProbe.confirmedAbsentInAllInternal, true);

  // 5. Partial internal outage (Server #1 404, Server #2 503) MUST mark confirmedAbsentInAllInternal = false & warn!
  const partialFinal = await finalizeExternalFixWithAllNexusDoubleCheck({
    reconciliation: missingRecon,
    ecosystem: 'java-maven',
    packageKey: 'com.vendor:shared-lib',
    installedVersion: '2.1.0',
    nexusUrls: ['https://nexus-a.internal/repo', 'https://nexus-down.internal/repo'],
    allowExternalNetwork: false,
    fetchImpl: async (url) => {
      const u = String(url);
      if (u.includes('nexus-a.internal')) return { ok: false, status: 404, text: async () => '' };
      return { ok: false, status: 503, text: async () => 'service unavailable' };
    }
  });
  assert.equal(partialFinal.selectedVersion, null);
  assert.equal(partialFinal.externalFixRecordOnly, true);
  assert.equal(partialFinal.internalNexusExhaustion.confirmedAbsentInAllInternal, false);
  assert.deepEqual(partialFinal.internalNexusExhaustion.unreachableRegistries, ['https://nexus-down.internal/repo']);
  assert.match(partialFinal.note, /unreachable/i);

  // 6. OpenCode kit lite-triage.mjs auto-discovers Agent.md multi-Nexus URLs & promotes direct-probe internal hit!
  const liteTriageMod = await import(
    `file:///${path
      .resolve('packages/foss-remediator-opencode-kit/.opencode/skills/foss-remediator/scripts/lite-triage.mjs')
      .replace(/\\/g, '/')}`
  );
  const liteRes = await liteTriageMod.runLiteTriage({
    repoDir,
    ecosystem: 'java-maven',
    rows: [
      { cveId: 'CVE-2025-8881', packageKey: 'com.vendor:in-uk-only', installedVersion: '1.0.0', internalFixedVersions: [] },
      { cveId: 'CVE-2025-8882', packageKey: 'com.vendor:truly-external', installedVersion: '1.0.0', internalFixedVersions: [] }
    ],
    fetchImpl: async (url) => {
      const u = String(url);
      if (u.includes('api.osv.dev/v1/vulns/CVE-2025-8881')) {
        return { ok: true, status: 200, json: async () => ({ affected: [{ package: { ecosystem: 'Maven', name: 'com.vendor:in-uk-only' }, ranges: [{ events: [{ fixed: '1.2.0' }] }] }] }) };
      }
      if (u.includes('api.osv.dev/v1/vulns/CVE-2025-8882')) {
        return { ok: true, status: 200, json: async () => ({ affected: [{ package: { ecosystem: 'Maven', name: 'com.vendor:truly-external' }, ranges: [{ events: [{ fixed: '1.5.0' }] }] }] }) };
      }
      if (u.includes('nexus-uk.internal') && u.includes('in-uk-only-1.2.0.pom')) {
        return { ok: true, status: 200, text: async () => '<project/>' };
      }
      return { ok: false, status: 404, text: async () => '' };
    }
  });
  assert.ok(liteRes.configuredInternalNexusUrls.length >= 3, 'lite-triage must auto-discover all internal Nexus URLs from Agent.md & pom.xml');
  const ukHit = liteRes.findings.find((f) => f.cveId === 'CVE-2025-8881');
  const extMiss = liteRes.findings.find((f) => f.cveId === 'CVE-2025-8882');
  assert.equal(ukHit.tier, 'TIER_1', 'Version found via exact probe on Server #2 MUST promote back to internal Tier 1 fix');
  assert.equal(ukHit.selectedVersion, '1.2.0');
  assert.equal(ukHit.externalFixRecordOnly, false);
  assert.equal(extMiss.tier, 'TIER_3');
  assert.equal(extMiss.selectedVersion, null);
  assert.equal(extMiss.externalFixRecordOnly, true);
  assert.equal(extMiss.externalFixVersion, '1.5.0');
  assert.equal(extMiss.internalNexusExhaustion.confirmedAbsentInAllInternal, true);
});

test('p0-8: Triage extracts Sonatype IQ minimum fix version into SQLite, prevents false no-fix internal reports, and only looks up external fixes when truly no internal min fix exists', async () => {
  // 1. Unit verify canonical `iqMinFixVersion` / `iqMinSameMajorFixVersion` extraction across ALL IQ report signals
  const iqRawReport = {
    reportHtmlUrl: 'https://iq.corp.internal/ui/links/application/minfix-app/report/rep-80',
    components: [
      {
        componentIdentifier: { format: 'maven', coordinates: { groupId: 'com.corp', artifactId: 'payments-sdk', version: '2.1.0' } },
        remediation: {
          versionChanges: [
            { type: 'next-non-failing', data: { component: { componentIdentifier: { coordinates: { version: '2.1.5' } } } } },
            { type: 'next-no-violations', data: { component: { componentIdentifier: { coordinates: { version: '3.0.0' } } } } }
          ]
        },
        securityData: {
          securityIssues: [{ reference: 'CVE-2026-1001', severity: 8.8, cwe: 'CWE-502' }]
        }
      },
      {
        componentIdentifier: { format: 'maven', coordinates: { groupId: 'org.example', artifactId: 'range-lib', version: '2.14.0' } },
        securityData: {
          securityIssues: [{ reference: 'CVE-2026-1003', severity: 9.1, vulnerableVersionRange: '[2.0.0,2.17.1)' }]
        }
      },
      {
        componentIdentifier: { format: 'maven', coordinates: { groupId: 'org.example', artifactId: 'policy-lib', version: '3.1.0' } },
        policyViolations: [{ reason: 'Security-High: upgrade to version 3.2.4 to remediate CVE-2026-1004' }],
        securityData: {
          securityIssues: [{ reference: 'CVE-2026-1004', severity: 7.5 }]
        }
      }
    ]
  };

  const detail1 = extractCveDetailsFromIqReport(iqRawReport, { cveId: 'CVE-2026-1001', packageKey: 'com.corp:payments-sdk' });
  assert.equal(detail1.found, true);
  assert.equal(detail1.iqMinFixVersion, '2.1.5');
  assert.equal(detail1.iqMinSameMajorFixVersion, '2.1.5');

  const detailRange = extractCveDetailsFromIqReport(iqRawReport, { cveId: 'CVE-2026-1003', packageKey: 'org.example:range-lib' });
  assert.equal(detailRange.iqMinFixVersion, '2.17.1');

  const detailPolicy = extractCveDetailsFromIqReport(iqRawReport, { cveId: 'CVE-2026-1004', packageKey: 'org.example:policy-lib' });
  assert.equal(detailPolicy.iqMinFixVersion, '3.2.4');

  const scannerRows = extractAllCvesFromIqReport(iqRawReport, {
    applicationId: 'minfix-app',
    appName: 'minfix-app',
    repoUrl: 'https://github.internal/org/minfix-app'
  });
  const sRow1 = scannerRows.find((r) => r.cveId === 'CVE-2026-1001');
  const sRowRange = scannerRows.find((r) => r.cveId === 'CVE-2026-1003');
  const sRowPolicy = scannerRows.find((r) => r.cveId === 'CVE-2026-1004');
  assert.equal(sRow1.iqMinFixVersion, '2.1.5');
  assert.equal(sRow1.iqMinSameMajorFixVersion, '2.1.5');
  assert.equal(sRowRange.iqMinFixVersion, '2.17.1');
  assert.equal(sRowPolicy.iqMinFixVersion, '3.2.4');

  // 2. End-to-end daily scan + SQLite persistence:
  //    - CVE-2026-1001 has IQ min fix `2.1.5` while Nexus #1 returns stale `2.1.0` & Nexus #2 returns 503 (partial outage):
  //      MUST preserve internal IQ min fix (Tier 1, NO false no-fix internal, NO external Maven Central lookup!)
  //      and persist `iq_min_fix_version = '2.1.5'` in SQLite `findings` & `v_latest_app_findings`.
  //    - CVE-2026-1002 has NO IQ fix & ALL internal Nexus servers confirm 404 -> runs external lookup (record-only!),
  //      persists `iq_min_fix_version IS NULL`, `target_version IS NULL`, `external_fix_version = '1.4.0'`,
  //      `external_fix_url`, `external_fix_record_only = 1` in SQLite, and leaves `pom.xml` untouched for that dep!
  const repoDir = makeTmpDir('foss-p0-8-repo-');
  const workRoot = makeTmpDir('foss-p0-8-work-');
  const dataDir = makeTmpDir('foss-p0-8-ledger-');
  const outDir = makeTmpDir('foss-p0-8-out-');
  fs.mkdirSync(path.join(repoDir, 'src', 'main', 'java', 'com', 'bank'), { recursive: true });
  const initialPom = `<project><modelVersion>4.0.0</modelVersion><groupId>com.bank</groupId><artifactId>minfix-app</artifactId><version>1.0.0</version>
  <dependencies>
    <dependency><groupId>com.corp</groupId><artifactId>payments-sdk</artifactId><version>2.1.0</version></dependency>
    <dependency><groupId>com.vendor</groupId><artifactId>ext-only-lib</artifactId><version>1.0.0</version></dependency>
  </dependencies>
</project>\n`;
  fs.writeFileSync(path.join(repoDir, 'pom.xml'), initialPom, 'utf8');
  fs.writeFileSync(
    path.join(repoDir, 'src', 'main', 'java', 'com', 'bank', 'Service.java'),
    `package com.bank;
import com.corp.payments.PayClient;
import com.vendor.extonly.ExtHelper;
public class Service {
  public String run(String x) { return new PayClient().pay(x) + new ExtHelper().call(x); }
}\n`,
    'utf8'
  );
  fs.writeFileSync(
    path.join(repoDir, 'Agent.md'),
    `# App Config\n- sonatype_iq_server_url: https://iq.corp.internal\n- nexus_urls: https://nexus-hk.internal/repo, https://nexus-uk.internal/repo\n`,
    'utf8'
  );

  const jsonResp = (obj) => {
    const raw = JSON.stringify(obj);
    return { ok: true, status: 200, json: async () => obj, text: async () => raw };
  };
  const publicLookupCalls = [];
  const iqAndNexusFetch = async (url) => {
    const u = String(url);
    if (u.includes('repo1.maven.org')) {
      publicLookupCalls.push(u);
      if (u.includes('ext-only-lib')) {
        return {
          ok: true,
          status: 200,
          text: async () => '<metadata><versioning><versions><version>1.0.0</version><version>1.4.0</version></versions></versioning></metadata>'
        };
      }
      return { ok: false, status: 404, text: async () => '' };
    }
    if (u.includes('iq.corp.internal/api/v2/applications?')) {
      return jsonResp({ applications: [{ id: 'int-80', publicId: 'minfix-app', name: 'minfix-app' }] });
    }
    if (u.includes('iq.corp.internal/api/v2/applications') && !u.includes('/reports/')) {
      return jsonResp({ applications: [{ id: 'int-80', publicId: 'minfix-app', name: 'minfix-app' }] });
    }
    if (u.includes('iq.corp.internal/api/v2/reports/applications/int-80')) {
      return jsonResp([
        {
          stage: 'build',
          evaluationDate: new Date().toISOString(),
          reportDataUrl: 'api/v2/applications/minfix-app/reports/rep-80/raw',
          reportHtmlUrl: 'ui/links/application/minfix-app/report/rep-80'
        }
      ]);
    }
    if (u.includes('iq.corp.internal/api/v2/applications/minfix-app/reports/rep-80/raw')) {
      return jsonResp({
        reportHtmlUrl: 'https://iq.corp.internal/ui/links/application/minfix-app/report/rep-80',
        components: [
          {
            componentIdentifier: { format: 'maven', coordinates: { groupId: 'com.corp', artifactId: 'payments-sdk', version: '2.1.0' } },
            remediation: {
              versionChanges: [
                { type: 'next-non-failing', data: { component: { componentIdentifier: { coordinates: { version: '2.1.5' } } } } },
                { type: 'next-no-violations', data: { component: { componentIdentifier: { coordinates: { version: '3.0.0' } } } } }
              ]
            },
            securityData: { securityIssues: [{ reference: 'CVE-2026-1001', severity: 8.5, cwe: 'CWE-502' }] }
          },
          {
            componentIdentifier: { format: 'maven', coordinates: { groupId: 'com.vendor', artifactId: 'ext-only-lib', version: '1.0.0' } },
            securityData: { securityIssues: [{ reference: 'CVE-2026-1002', severity: 9.0, cwe: 'CWE-20' }] }
          }
        ]
      });
    }
    if (u.includes('iq.corp.internal/api/v2/components/remediation')) {
      return jsonResp({ remediation: { versionChanges: [] } });
    }
    // Internal Nexus responses:
    // - payments-sdk: Server #1 returns stale metadata (`2.1.0` only) & 404 on direct probe; Server #2 is temporarily 503 unreachable!
    // - ext-only-lib: BOTH internal Nexus servers confirm 404 absent!
    if (u.includes('payments-sdk')) {
      if (u.includes('nexus-hk.internal') && u.includes('maven-metadata.xml')) {
        return { ok: true, status: 200, text: async () => '<metadata><versioning><versions><version>2.1.0</version></versions></versioning></metadata>' };
      }
      if (u.includes('nexus-hk.internal')) {
        return { ok: false, status: 404, text: async () => '' };
      }
      if (u.includes('nexus-uk.internal')) {
        return { ok: false, status: 503, text: async () => 'temporarily unavailable' };
      }
    }
    if (u.includes('ext-only-lib')) {
      if (u.includes('nexus-hk.internal') || u.includes('nexus-uk.internal')) {
        return { ok: false, status: 404, text: async () => '' };
      }
    }
    return { ok: false, status: 404, text: async () => '' };
  };

  const scanRes = await runDailyCyberOrgScan({
    apps: [
      {
        applicationId: 'minfix-app',
        appName: 'minfix-app',
        repoUrl: 'https://github.internal/org/minfix-app',
        branch: 'main'
      }
    ],
    repoMap: { 'minfix-app': repoDir },
    dataDir,
    outDir,
    workRoot,
    snapshotDate: '2026-12-23',
    offline: false,
    allowLiveAdvisory: false,
    skipBuildExec: true,
    verifyBuild: false,
    showProgress: false,
    enableWatchdog: false,
    iqScanExecutor: async () => {
      throw new Error('REST discovery should have succeeded without CLM build fallback in p0-8');
    },
    iqFetchImpl: iqAndNexusFetch,
    nexusFetchImpl: iqAndNexusFetch,
    advisoryFetchImpl: iqAndNexusFetch,
    advisoryMap: {
      'CVE-2026-1002': {
        cveId: 'CVE-2026-1002',
        packageKey: 'com.vendor:ext-only-lib',
        severity: 'CRITICAL',
        fixedVersions: ['1.4.0'],
        references: ['https://osv.dev/vulnerability/CVE-2026-1002']
      }
    }
  });

  assert.equal(scanRes.apps.length, 1);
  // External Maven Central lookup MUST NOT have been called for `payments-sdk` (internal IQ min fix preserved!)
  assert.equal(
    publicLookupCalls.some((u) => u.includes('payments-sdk')),
    false,
    'Must NEVER query public external registries when Sonatype IQ already supplied a preserved internal minimum fix'
  );

  // Verify triage & manifest outcome on the returned app result:
  // `payments-sdk` upgraded to 2.1.5 (NOT falsely no-fix!), while `ext-only-lib` stayed untouched (record-only!)
  const appCves = scanRes.apps[0].cves || [];
  const c1 = appCves.find((c) => c.cveId === 'CVE-2026-1001');
  const c2 = appCves.find((c) => c.cveId === 'CVE-2026-1002');
  assert.ok(c1 && c2, 'Both IQ CVEs must be triaged');
  assert.equal(c1.iqMinFixVersion, '2.1.5');
  assert.equal(c1.targetVersion, '2.1.5');
  assert.equal(c1.track, 'MINOR_OR_PATCH_UPGRADE');
  assert.equal(c1.externalFixRecordOnly, false);
  assert.equal(c2.iqMinFixVersion, null);
  assert.equal(c2.targetVersion, null);
  assert.equal(c2.track, 'NO_FIX_REMEDIATION_PLAN');
  assert.equal(c2.externalFixVersion, '1.4.0');
  assert.equal(c2.externalFixUrl, 'https://central.sonatype.com/artifact/com.vendor/ext-only-lib/1.4.0');
  assert.equal(c2.externalFixRecordOnly, true);
  // Original repoDir must stay clean (isolated workspace), and if workspace persists its pom.xml reflects only payments-sdk upgrade
  const origPom = fs.readFileSync(path.join(repoDir, 'pom.xml'), 'utf8');
  assert.match(origPom, /<artifactId>ext-only-lib<\/artifactId>\s*<version>1\.0\.0<\/version>/);

  // Verify SQLite `findings` table AND `v_latest_app_findings` view recorded `iq_min_fix_version` & record-only external fields!
  const ledger = openCyberLedger(dataDir, { readonly: true });
  try {
    const dbRows = ledger.db
      .prepare(
        `SELECT finding_id, package_key, target_version, track, iq_min_fix_version, iq_min_same_major_fix_version,
                external_fix_version, external_fix_url, external_fix_record_only, nexus_status
         FROM v_latest_app_findings
         WHERE application_id = 'minfix-app'
         ORDER BY finding_id`
      )
      .all();
    const r1 = dbRows.find((r) => r.finding_id === 'CVE-2026-1001');
    const r2 = dbRows.find((r) => r.finding_id === 'CVE-2026-1002');
    assert.ok(r1, 'CVE-2026-1001 must exist in v_latest_app_findings');
    assert.equal(r1.iq_min_fix_version, '2.1.5', 'SQLite must persist iq_min_fix_version from Sonatype IQ');
    assert.equal(r1.iq_min_same_major_fix_version, '2.1.5');
    assert.equal(r1.target_version, '2.1.5', 'Must NOT falsely report no-fix internal when IQ min fix is preserved');
    assert.equal(r1.track, 'MINOR_OR_PATCH_UPGRADE');
    assert.equal(r1.external_fix_version, null);
    assert.equal(r1.external_fix_record_only, 0);

    assert.ok(r2, 'CVE-2026-1002 must exist in v_latest_app_findings');
    assert.equal(r2.iq_min_fix_version, null);
    assert.equal(r2.target_version, null, 'External-only fix must NEVER become target_version');
    assert.equal(r2.track, 'NO_FIX_REMEDIATION_PLAN');
    assert.equal(r2.external_fix_version, '1.4.0');
    assert.equal(r2.external_fix_url, 'https://central.sonatype.com/artifact/com.vendor/ext-only-lib/1.4.0');
    assert.equal(r2.external_fix_record_only, 1);

    const breakdown = ledger.queryAppVulnerabilityBreakdown({ applicationId: 'minfix-app' });
    const bf1 = breakdown.applications[0].findings.find((f) => f.cveId === 'CVE-2026-1001');
    const bf2 = breakdown.applications[0].findings.find((f) => f.cveId === 'CVE-2026-1002');
    assert.equal(bf1.iqMinFixVersion, '2.1.5');
    assert.equal(bf2.externalFixVersion, '1.4.0');
    assert.equal(bf2.externalFixRecordOnly, true);
  } finally {
    ledger.close();
  }

  // 3. OpenCode kit `lite-triage.mjs` extracts `iqMinFixVersion` from IQ export & prevents false no-fix internal reports
  const liteTriageMod = await import(
    `file:///${path
      .resolve('packages/foss-remediator-opencode-kit/.opencode/skills/foss-remediator/scripts/lite-triage.mjs')
      .replace(/\\/g, '/')}`
  );
  const iqExportRows = liteTriageMod.extractIqExportRows(iqRawReport);
  const exp1 = iqExportRows.find((r) => r.cveId === 'CVE-2026-1001');
  const expRange = iqExportRows.find((r) => r.cveId === 'CVE-2026-1003');
  assert.equal(exp1.iqMinFixVersion, '2.1.5');
  assert.equal(expRange.iqMinFixVersion, '2.17.1');

  let osvCalledForPreservedIq = false;
  const liteRes = await liteTriageMod.runLiteTriage({
    ecosystem: 'java-maven',
    nexusUrls: ['https://nexus-hk.internal/repo', 'https://nexus-uk.internal/repo'],
    rows: [exp1],
    fetchImpl: async (url) => {
      const u = String(url);
      if (u.includes('api.osv.dev')) {
        osvCalledForPreservedIq = true;
        return { ok: false, status: 404, json: async () => null };
      }
      if (u.includes('nexus-hk.internal') && u.includes('maven-metadata.xml')) {
        return { ok: true, status: 200, text: async () => '<metadata><versioning><versions><version>2.1.0</version></versions></versioning></metadata>' };
      }
      if (u.includes('nexus-hk.internal')) return { ok: false, status: 404, text: async () => '' };
      return { ok: false, status: 503, text: async () => 'service unavailable' };
    }
  });
  assert.equal(osvCalledForPreservedIq, false, 'lite-triage must NOT query external OSV when IQ already gave same-major min fix');
  assert.equal(liteRes.findings[0].iqMinFixVersion, '2.1.5');
  assert.equal(liteRes.findings[0].selectedVersion, '2.1.5', 'lite-triage must preserve IQ min fix instead of falsely reporting no-fix internal');
  assert.equal(liteRes.findings[0].tier, 'TIER_1');
  assert.equal(liteRes.findings[0].externalFixRecordOnly, false);
});

test('p0-9: Triage captures & records full Sonatype IQ advisory in SQLite and ONLY triggers external reliable lookup when latest internal versions cannot meet the advisory minimum requirement', async () => {
  const iqReportWithAdvisories = {
    reportHtmlUrl: 'https://iq.corp.internal/ui/links/application/advisory-app/report/rep-90',
    components: [
      {
        componentIdentifier: { format: 'maven', coordinates: { groupId: 'com.vendor', artifactId: 'major-lib', version: '2.1.0' } },
        securityData: {
          securityIssues: [
            {
              reference: 'CVE-2026-2001',
              source: 'sonatype',
              severity: 9.1,
              cwe: 'CWE-502',
              url: 'https://ossindex.sonatype.org/vulnerability/CVE-2026-2001',
              summary: 'Unsafe deserialization in major-lib before 3.0.0',
              explanation: 'Versions prior to 3.0.0 deserialize untrusted payloads without allowlist validation.',
              recommendation: 'Upgrade to version 3.0.0 or later to remediate this RCE.',
              vulnerableVersionRange: '[2.0.0,3.0.0)'
            }
          ]
        }
      },
      {
        componentIdentifier: { format: 'maven', coordinates: { groupId: 'com.vendor', artifactId: 'lagging-lib', version: '2.1.0' } },
        securityData: {
          securityIssues: [
            {
              reference: 'CVE-2026-2002',
              source: 'OSSINDEX',
              severity: 8.4,
              cwe: 'CWE-22',
              url: 'https://ossindex.sonatype.org/vulnerability/CVE-2026-2002',
              summary: 'Path traversal in lagging-lib archive extraction',
              recommendation: 'Fixed in version 2.5.0; update to 2.5.0 or higher.',
              vulnerableVersionRange: '[2.0.0,2.5.0)'
            }
          ]
        }
      }
    ]
  };

  // 1. Verify full advisory capture & prose/range minimum fix extraction
  const detMajor = extractCveDetailsFromIqReport(iqReportWithAdvisories, { cveId: 'CVE-2026-2001', packageKey: 'com.vendor:major-lib' });
  assert.equal(detMajor.found, true);
  assert.equal(detMajor.iqMinFixVersion, '3.0.0');
  assert.equal(detMajor.advisory.source, 'sonatype');
  assert.equal(detMajor.advisory.advisoryUrl, 'https://ossindex.sonatype.org/vulnerability/CVE-2026-2001');
  assert.match(detMajor.advisory.summary, /Unsafe deserialization/);
  assert.equal(detMajor.advisory.vulnerableVersionRange, '[2.0.0,3.0.0)');

  // 2. End-to-end daily scan + SQLite persistence with allowLiveAdvisory: true:
  //    - major-lib: internal Nexus has 3.0.5 >= 3.0.0 -> ZERO external OSV/NVD/Maven Central calls!
  //    - lagging-lib: internal Nexus only has 2.3.0 < 2.5.0 (404 for 2.5.0) -> triggers external reliable lookup (2.5.2, RECORD-ONLY)!
  const repoDir = makeTmpDir('foss-p0-9-repo-');
  const workRoot = makeTmpDir('foss-p0-9-work-');
  const dataDir = makeTmpDir('foss-p0-9-ledger-');
  const outDir = makeTmpDir('foss-p0-9-out-');
  fs.mkdirSync(path.join(repoDir, 'src', 'main', 'java', 'com', 'bank'), { recursive: true });
  fs.writeFileSync(
    path.join(repoDir, 'pom.xml'),
    `<project><modelVersion>4.0.0</modelVersion><groupId>com.bank</groupId><artifactId>advisory-app</artifactId><version>1.0.0</version>
  <dependencies>
    <dependency><groupId>com.vendor</groupId><artifactId>major-lib</artifactId><version>2.1.0</version></dependency>
    <dependency><groupId>com.vendor</groupId><artifactId>lagging-lib</artifactId><version>2.1.0</version></dependency>
  </dependencies>
</project>\n`,
    'utf8'
  );
  fs.writeFileSync(
    path.join(repoDir, 'src', 'main', 'java', 'com', 'bank', 'App.java'),
    `package com.bank;
import com.vendor.majorlib.MajorClient;
import com.vendor.lagginglib.ArchiveHelper;
public class App {
  public String run(String s) { return new MajorClient().exec(s) + new ArchiveHelper().extract(s); }
}\n`,
    'utf8'
  );
  fs.writeFileSync(
    path.join(repoDir, 'Agent.md'),
    `# App Config\n- sonatype_iq_server_url: https://iq.corp.internal\n- nexus_urls: https://nexus-hk.internal/repo\n`,
    'utf8'
  );

  const jsonResp = (obj) => {
    const raw = JSON.stringify(obj);
    return { ok: true, status: 200, json: async () => obj, text: async () => raw };
  };
  const externalCalls = [];
  const mockFetch = async (url) => {
    const u = String(url);
    if (/api\.osv\.dev|services\.nvd\.nist\.gov|repo1\.maven\.org|api\.first\.org/i.test(u)) {
      externalCalls.push(u);
      if (u.includes('repo1.maven.org') && u.includes('lagging-lib')) {
        return {
          ok: true,
          status: 200,
          text: async () => '<metadata><versioning><versions><version>2.1.0</version><version>2.5.0</version><version>2.5.2</version></versions></versioning></metadata>'
        };
      }
      if (u.includes('api.osv.dev/v1/vulns/CVE-2026-2002')) {
        return jsonResp({
          id: 'CVE-2026-2002',
          affected: [{ package: { ecosystem: 'Maven', name: 'com.vendor:lagging-lib' }, ranges: [{ events: [{ fixed: '2.5.0' }] }] }]
        });
      }
      return { ok: false, status: 404, text: async () => '' };
    }
    if (u.includes('iq.corp.internal/api/v2/applications') && !u.includes('/reports/')) {
      return jsonResp({ applications: [{ id: 'int-90', publicId: 'advisory-app', name: 'advisory-app' }] });
    }
    if (u.includes('iq.corp.internal/api/v2/reports/applications/int-90')) {
      return jsonResp([
        {
          stage: 'build',
          evaluationDate: new Date().toISOString(),
          reportDataUrl: 'api/v2/applications/advisory-app/reports/rep-90/raw',
          reportHtmlUrl: 'ui/links/application/advisory-app/report/rep-90'
        }
      ]);
    }
    if (u.includes('iq.corp.internal/api/v2/applications/advisory-app/reports/rep-90/raw')) {
      return jsonResp(iqReportWithAdvisories);
    }
    if (u.includes('iq.corp.internal/api/v2/components/remediation')) {
      return jsonResp({ remediation: { versionChanges: [] } });
    }
    if (u.includes('nexus-hk.internal') && u.includes('major-lib') && u.includes('maven-metadata.xml')) {
      return { ok: true, status: 200, text: async () => '<metadata><versioning><versions><version>2.1.0</version><version>3.0.5</version></versions></versioning></metadata>' };
    }
    if (u.includes('nexus-hk.internal') && u.includes('lagging-lib') && u.includes('maven-metadata.xml')) {
      return { ok: true, status: 200, text: async () => '<metadata><versioning><versions><version>2.1.0</version><version>2.3.0</version></versions></versioning></metadata>' };
    }
    return { ok: false, status: 404, text: async () => '' };
  };

  const scanRes = await runDailyCyberOrgScan({
    apps: [{ applicationId: 'advisory-app', appName: 'advisory-app', repoUrl: 'https://github.internal/org/advisory-app', branch: 'main' }],
    repoMap: { 'advisory-app': repoDir },
    dataDir,
    outDir,
    workRoot,
    snapshotDate: '2026-12-24',
    offline: false,
    allowLiveAdvisory: true,
    skipBuildExec: true,
    verifyBuild: false,
    showProgress: false,
    enableWatchdog: false,
    iqScanExecutor: async () => {
      throw new Error('REST discovery should have succeeded without CLM build fallback in p0-9');
    },
    iqFetchImpl: mockFetch,
    nexusFetchImpl: mockFetch,
    advisoryFetchImpl: mockFetch
  });

  assert.equal(scanRes.apps.length, 1);
  // CRITICAL GATE CHECK: ZERO external calls for `CVE-2026-2001` / `major-lib` because internal 3.0.5 >= IQ advisory min 3.0.0!
  assert.equal(
    externalCalls.some((u) => u.includes('CVE-2026-2001') || u.includes('major-lib')),
    false,
    `Must NEVER call external reliable sources when latest internal version (3.0.5) already meets IQ advisory min (3.0.0). Calls: ${externalCalls.join(', ')}`
  );
  // External lookup MUST have run for `lagging-lib` because internal latest 2.3.0 < IQ advisory min 2.5.0!
  assert.equal(
    externalCalls.some((u) => u.includes('CVE-2026-2002') || u.includes('lagging-lib')),
    true,
    'Must trigger external reliable lookup when latest internal version (2.3.0) cannot meet IQ advisory min (2.5.0)'
  );

  // Verify SQLite `v_latest_app_findings` recorded full IQ advisory + internal-vs-advisory comparison!
  const ledger = openCyberLedger(dataDir, { readonly: true });
  try {
    const rows = ledger.db
      .prepare(
        `SELECT finding_id, target_version, iq_min_fix_version, iq_advisory_source, iq_advisory_url,
                iq_advisory_summary, iq_vulnerable_version_range, internal_latest_version,
                internal_meets_advisory_min, external_fix_version, external_fix_url, external_fix_record_only
         FROM v_latest_app_findings
         WHERE application_id = 'advisory-app'
         ORDER BY finding_id`
      )
      .all();
    const rMajor = rows.find((r) => r.finding_id === 'CVE-2026-2001');
    const rLag = rows.find((r) => r.finding_id === 'CVE-2026-2002');

    assert.ok(rMajor);
    assert.equal(rMajor.iq_min_fix_version, '3.0.0');
    assert.equal(rMajor.iq_advisory_source, 'sonatype');
    assert.equal(rMajor.iq_advisory_url, 'https://ossindex.sonatype.org/vulnerability/CVE-2026-2001');
    assert.match(rMajor.iq_advisory_summary, /Unsafe deserialization/);
    assert.equal(rMajor.iq_vulnerable_version_range, '[2.0.0,3.0.0)');
    assert.equal(rMajor.internal_latest_version, '3.0.5');
    assert.equal(rMajor.internal_meets_advisory_min, 1);
    assert.equal(rMajor.target_version, '3.0.5');
    assert.equal(rMajor.external_fix_version, null);
    assert.equal(rMajor.external_fix_record_only, 0);

    assert.ok(rLag);
    assert.equal(rLag.iq_min_fix_version, '2.5.0');
    assert.equal(rLag.iq_advisory_source, 'OSSINDEX');
    assert.equal(rLag.iq_advisory_url, 'https://ossindex.sonatype.org/vulnerability/CVE-2026-2002');
    assert.equal(rLag.iq_vulnerable_version_range, '[2.0.0,2.5.0)');
    assert.equal(rLag.internal_latest_version, '2.3.0');
    assert.equal(rLag.internal_meets_advisory_min, 0);
    assert.equal(rLag.target_version, null, 'External-only fix must NEVER become target_version');
    assert.equal(rLag.external_fix_version, '2.5.2');
    assert.equal(rLag.external_fix_url, 'https://central.sonatype.com/artifact/com.vendor/lagging-lib/2.5.2');
    assert.equal(rLag.external_fix_record_only, 1);
  } finally {
    ledger.close();
  }

  // 3. Standalone OpenCode kit `lite-triage.mjs` parity check
  const liteTriageMod = await import(
    `file:///${path
      .resolve('packages/foss-remediator-opencode-kit/.opencode/skills/foss-remediator/scripts/lite-triage.mjs')
      .replace(/\\/g, '/')}`
  );
  const liteRows = liteTriageMod.extractIqExportRows(iqReportWithAdvisories);
  const liteExtCalls = [];
  const liteOut = await liteTriageMod.runLiteTriage({
    ecosystem: 'java-maven',
    nexusUrls: ['https://nexus-hk.internal/repo'],
    rows: liteRows,
    fetchImpl: async (url) => {
      const u = String(url);
      if (u.includes('api.osv.dev')) {
        liteExtCalls.push(u);
        if (u.includes('CVE-2026-2002')) {
          return jsonResp({
            affected: [{ package: { ecosystem: 'Maven', name: 'com.vendor:lagging-lib' }, ranges: [{ events: [{ fixed: '2.5.0' }] }] }]
          });
        }
        return { ok: false, status: 404, json: async () => null };
      }
      if (u.includes('major-lib') && u.includes('maven-metadata.xml')) {
        return { ok: true, status: 200, text: async () => '<metadata><versioning><versions><version>2.1.0</version><version>3.0.5</version></versions></versioning></metadata>' };
      }
      if (u.includes('lagging-lib') && u.includes('maven-metadata.xml')) {
        return { ok: true, status: 200, text: async () => '<metadata><versioning><versions><version>2.1.0</version><version>2.3.0</version></versions></versioning></metadata>' };
      }
      return { ok: false, status: 404, text: async () => '' };
    }
  });
  assert.equal(liteExtCalls.some((u) => u.includes('CVE-2026-2001')), false, 'lite-triage must skip OSV when internal 3.0.5 meets IQ min 3.0.0');
  assert.equal(liteExtCalls.some((u) => u.includes('CVE-2026-2002')), true, 'lite-triage must query OSV when internal 2.3.0 < IQ min 2.5.0');
  const lMajor = liteOut.findings.find((f) => f.cveId === 'CVE-2026-2001');
  const lLag = liteOut.findings.find((f) => f.cveId === 'CVE-2026-2002');
  assert.equal(lMajor.iqAdvisory.advisoryUrl, 'https://ossindex.sonatype.org/vulnerability/CVE-2026-2001');
  assert.equal(lMajor.internalLatestVersion, '3.0.5');
  assert.equal(lMajor.internalMeetsAdvisoryMin, true);
  assert.equal(lMajor.externalLookupTriggered, false);
  assert.equal(lMajor.selectedVersion, '3.0.5');
  assert.equal(lLag.iqAdvisory.vulnerableVersionRange, '[2.0.0,2.5.0)');
  assert.equal(lLag.internalLatestVersion, '2.3.0');
  assert.equal(lLag.internalMeetsAdvisoryMin, false);
  assert.equal(lLag.externalLookupTriggered, true);
  assert.equal(lLag.selectedVersion, null);
  assert.equal(lLag.externalFixVersion, '2.5.0');
  assert.equal(lLag.externalFixRecordOnly, true);
});
