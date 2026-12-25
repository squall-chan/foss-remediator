import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import {
  clearRuntimeDiscoveryCache,
  detectRuntimeMismatchFromBuildLog,
  discoverInstalledJdks,
  discoverInstalledNodeRuntimes,
  discoverInstalledPythonRuntimes,
  extractToolchainAndNexusFromText,
  resolveInternalToolchainSetup,
  selectBestMatchingJdkRuntime,
  selectBestMatchingRuntime
} from '../lib/runtime-resolver.mjs';
import { loadSdlcContext } from '../lib/sdlc-context.mjs';
import {
  discoverInternalRegistryUrls,
  evaluateInternalMeetsAdvisoryMinimum,
  filterAndRankRegistriesForEcosystem,
  finalizeExternalFixWithAllNexusDoubleCheck,
  getMultiNexusHealthSnapshot,
  queryExternalPublicRegistryFix,
  queryNexusAvailableVersions,
  queryNexusAvailableVersionsBatch,
  reconcileFixWithNexus,
  resetMultiNexusOriginHealth
} from '../lib/nexus-registry.mjs';
import { buildMultiNexusBuildOverlay } from '../lib/build-accelerator.mjs';
import { runDynamicRemediationLoop } from '../lib/dynamic-remediation-loop.mjs';
import { buildTieredPrPackagesForRepo } from '../lib/tiered-pr-packager.mjs';
import { inspectXlsxZipEntries } from '../lib/excel-exporter.mjs';
import { openCyberLedger } from '../lib/ledger-store.mjs';
import { TRACKS } from '../lib/state-machine.mjs';
import {
  filterAndRankLiteRegistries,
  resetLiteOriginHealth,
  runLiteTriage
} from '../../packages/foss-remediator-opencode-kit/.opencode/skills/foss-remediator/scripts/lite-triage.mjs';
import { buildMultiNexusBuildOverlayLite } from '../../packages/foss-remediator-opencode-kit/.opencode/skills/foss-remediator/scripts/lite-runtime.mjs';
import { exportTierLite } from '../../packages/foss-remediator-opencode-kit/.opencode/skills/foss-remediator/scripts/lite-package.mjs';
import { detectRuntimeMismatchLite } from '../../packages/foss-remediator-opencode-kit/.opencode/skills/foss-remediator/scripts/lite-gate.mjs';

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function createMockJdkHome(rootDir, folderName, javaVersion) {
  const home = path.join(rootDir, folderName);
  const binDir = path.join(home, 'bin');
  fs.mkdirSync(binDir, { recursive: true });
  fs.writeFileSync(path.join(home, 'release'), `JAVA_VERSION="${javaVersion}"\n`, 'utf8');
  const exe = process.platform === 'win32' ? 'java.exe' : 'java';
  fs.writeFileSync(path.join(binDir, exe), 'stub', 'utf8');
  return home;
}

function createMockNodeHome(rootDir, folderName) {
  const home = path.join(rootDir, folderName);
  const binDir = process.platform === 'win32' ? home : path.join(home, 'bin');
  fs.mkdirSync(binDir, { recursive: true });
  const exe = process.platform === 'win32' ? 'node.exe' : 'node';
  fs.writeFileSync(path.join(binDir, exe), 'stub', 'utf8');
  return home;
}

function createMockPythonHome(rootDir, folderName) {
  const home = path.join(rootDir, folderName);
  const binDir = process.platform === 'win32' ? home : path.join(home, 'bin');
  fs.mkdirSync(binDir, { recursive: true });
  const exe = process.platform === 'win32' ? 'python.exe' : 'python3';
  fs.writeFileSync(path.join(binDir, exe), 'stub', 'utf8');
  return home;
}

test('v11: 4-tier toolchain setup precedence (User > Repo > Best-Effort Confluence > Host) & Confluence Nexus URL extraction', async () => {
  const tmp = makeTempDir('foss-v11-tc-');
  const jdksRoot = path.join(tmp, 'jdks');
  const jdk11 = createMockJdkHome(jdksRoot, 'temurin-11', '11.0.24');
  const jdk17 = createMockJdkHome(jdksRoot, 'temurin-17', '17.0.12');
  const jdk21 = createMockJdkHome(jdksRoot, 'temurin-21', '21.0.5');
  const installedJdks = discoverInstalledJdks({ scanDirs: [jdksRoot], env: {} });
  assert.deepEqual(installedJdks.map((j) => j.major), [11, 17, 21]);

  const repoDir = path.join(tmp, 'sample-java-repo');
  fs.mkdirSync(repoDir, { recursive: true });
  const confPagePath = path.join(tmp, 'confluence-toolchain-guide.md');
  fs.writeFileSync(
    confPagePath,
    [
      '# Internal Java Build & Nexus Setup Guide',
      '- Required Runtime: Use JDK 17 for standard Spring Boot 3 builds.',
      '- Internal Nexus Mirror: https://nexus-hk.internal/repository/maven-public',
      '- Secondary Artifactory: https://artifactory.internal/artifactory/libs-release',
      '- Upstream reference (should be filtered out): https://repo1.maven.org/maven2',
      '- Maven settings: mvn -s /corp/conf-settings.xml -Pbank-ci test'
    ].join('\n'),
    'utf8'
  );
  fs.writeFileSync(
    path.join(repoDir, 'Agent.md'),
    [
      '# Repo Agent Context',
      '- Confluence Setup Guide: https://confluence.internal/wiki/spaces/ENG/pages/999001/Java-Setup'
    ].join('\n'),
    'utf8'
  );

  const sdlcContext = await loadSdlcContext(repoDir, {
    confluenceMap: {
      'https://confluence.internal/wiki/spaces/ENG/pages/999001/Java-Setup': confPagePath
    },
    persist: false
  });
  assert.equal(sdlcContext.confluenceToolchainHints.jdkMajor, 17);
  assert.equal(sdlcContext.confluenceToolchainHints.mavenSettingsPath, '/corp/conf-settings.xml');
  assert.ok(sdlcContext.confluenceNexusUrls.includes('https://nexus-hk.internal/repository/maven-public'));
  assert.ok(sdlcContext.confluenceNexusUrls.includes('https://artifactory.internal/artifactory/libs-release'));
  assert.ok(!sdlcContext.confluenceNexusUrls.some((u) => u.includes('repo1.maven.org')));

  // Case 1: No user instruction and no pom.xml -> falls back cleanly to Tier 3 Confluence setup guide (JDK 17 + Nexus URLs)
  const fromConfluence = resolveInternalToolchainSetup({
    repoDir,
    ecosystem: 'java-maven',
    sdlcContext,
    installedJdks,
    env: { PATH: '/usr/bin' }
  });
  assert.equal(fromConfluence.runtime.jdkMajor, 17);
  assert.equal(fromConfluence.runtime.jdkPrecedenceSource, 'CONFLUENCE_SETUP_GUIDE');
  assert.equal(fromConfluence.scopedEnv.JAVA_HOME, jdk17);
  assert.ok(fromConfluence.confluenceSetupGuidesUsed);
  const discoveredInternal = discoverInternalRegistryUrls({ repoDir, sdlcContext, toolchainSetup: fromConfluence, env: {} });
  assert.ok(discoveredInternal.includes('https://nexus-hk.internal/repository/maven-public'));
  assert.ok(!discoveredInternal.some((u) => u.includes('repo1.maven.org')));

  // Case 2: Repo pom.xml pins <java.version>21</java.version> -> Tier 2 REPO_CONFIG overrides Confluence (JDK 17)
  fs.writeFileSync(
    path.join(repoDir, 'pom.xml'),
    '<project><properties><java.version>21</java.version></properties></project>',
    'utf8'
  );
  const fromRepo = resolveInternalToolchainSetup({
    repoDir,
    ecosystem: 'java-maven',
    sdlcContext,
    installedJdks,
    env: { PATH: '/usr/bin' }
  });
  assert.equal(fromRepo.runtime.jdkMajor, 21);
  assert.equal(fromRepo.runtime.jdkPrecedenceSource, 'REPO_CONFIG');
  assert.equal(fromRepo.scopedEnv.JAVA_HOME, jdk21);

  // Case 3: Explicit User Instruction specifies JDK 11 + custom settings -> Tier 1 USER_INSTRUCTION wins over Repo & Confluence!
  const beforeProcessJavaHome = process.env.JAVA_HOME;
  const fromUser = resolveInternalToolchainSetup({
    repoDir,
    ecosystem: 'java-maven',
    userInstructions: 'Use JDK 11 and mvn -s /corp/user-override-settings.xml test with https://nexus-user.internal/maven',
    sdlcContext,
    installedJdks,
    env: { PATH: '/usr/bin' }
  });
  assert.equal(fromUser.runtime.jdkMajor, 11);
  assert.equal(fromUser.runtime.jdkPrecedenceSource, 'USER_INSTRUCTION');
  assert.equal(fromUser.scopedEnv.JAVA_HOME, jdk11);
  assert.equal(fromUser.mavenSettingsPath, '/corp/user-override-settings.xml');
  assert.equal(fromUser.mavenSettingsSource, 'USER_INSTRUCTION');
  assert.ok(fromUser.nexusUrls.includes('https://nexus-user.internal/maven'));
  // Zero global process.env mutation guarantee (contention-free parallel builds!)
  assert.equal(process.env.JAVA_HOME, beforeProcessJavaHome);

  fs.rmSync(tmp, { recursive: true, force: true });
});

test('v11: dynamic runtime mismatch auto-recovery (JDK 17 -> JDK 21) and adaptive build timeout escalation (never immediately fail on timeout)', async () => {
  const tmp = makeTempDir('foss-v11-ooda-');
  const jdksRoot = path.join(tmp, 'jdks');
  const jdk17 = createMockJdkHome(jdksRoot, 'jdk-17', '17.0.12');
  const jdk21 = createMockJdkHome(jdksRoot, 'jdk-21', '21.0.5');
  const installedJdks = discoverInstalledJdks({ scanDirs: [jdksRoot], env: {} });
  const repoDir = path.join(tmp, 'svc-repo');
  fs.mkdirSync(repoDir, { recursive: true });

  // Verify classifier extracts exact JDK major from bytecode & javac errors
  const mm65 = detectRuntimeMismatchFromBuildLog('java.lang.UnsupportedClassVersionError: App has been compiled by a more recent version (class file version 65.0), this version of the Java Runtime only recognizes class file versions up to 61.0');
  assert.equal(mm65.mismatched, true);
  assert.equal(mm65.requiredMajor, 21);
  assert.equal(mm65.detectedCurrentMajor, 17);

  // 1. Dynamic Runtime Switch at 0 LLM tokens inside runDynamicRemediationLoop
  let switchedEnvSeen = null;
  const rtRes = await runDynamicRemediationLoop({
    repoDir,
    appName: 'jdk21-service',
    ecosystem: 'java-maven',
    activeCves: [{ cveId: 'CVE-2026-2100', packageKey: 'org.springframework:spring-core', installedVersion: '6.1.1', targetVersion: '6.1.14' }],
    installedJdks,
    initialRuntimeEnv: selectBestMatchingJdkRuntime({ requiredMajor: 17, installedJdks }).scopedEnv,
    initialBuildResult: {
      passed: false,
      exitCode: 1,
      error: 'class file has wrong version 65.0, should be 61.0'
    },
    buildProbe: async (meta) => {
      switchedEnvSeen = meta?.runtimeEnv;
      assert.equal(meta.action, 'PIVOT_SWITCH_BUILD_RUNTIME');
      assert.equal(meta.runtimeEnv?.JAVA_HOME, jdk21);
      return { passed: true, exitCode: 0, output: 'Tests run: 14, Failures: 0' };
    }
  });
  assert.equal(rtRes.recovered, true);
  assert.equal(rtRes.buildStatus, 'BUILD_PASSED_AFTER_RUNTIME_SWITCH');
  assert.equal(rtRes.selectedJdkMajor, 21);
  assert.equal(switchedEnvSeen?.JAVA_HOME, jdk21);
  assert.notEqual(jdk17, jdk21);

  // 2. Adaptive Build Timeout Adjustment: Pass 1 times out -> auto-scales 1.5x -> succeeds on retry instead of failing!
  const seenTimeouts = [];
  const timeoutRes = await runDynamicRemediationLoop({
    repoDir,
    appName: 'slow-monolith',
    ecosystem: 'java-maven',
    buildTimeoutMs: 10_000,
    maxAdaptiveTimeoutRetries: 2,
    activeCves: [{ cveId: 'CVE-2026-2200', packageKey: 'com.fasterxml.jackson.core:jackson-databind', installedVersion: '2.15.2', targetVersion: '2.15.4' }],
    initialBuildResult: {
      passed: false,
      timedOut: true,
      exitCode: 124,
      error: 'Process timed out after 10000ms: mvn'
    },
    buildProbe: async (meta) => {
      seenTimeouts.push(meta.timeoutMs);
      if (seenTimeouts.length === 1) {
        return { passed: false, timedOut: true, exitCode: 124, error: 'Process timed out after 15000ms: mvn' };
      }
      return { passed: true, exitCode: 0, output: 'Tests run: 42, Failures: 0' };
    }
  });
  assert.equal(timeoutRes.recovered, true);
  assert.equal(timeoutRes.buildStatus, 'BUILD_PASSED_AFTER_ADAPTIVE_TIMEOUT');
  assert.deepEqual(seenTimeouts, [15_000, 30_000]);
  assert.equal(timeoutRes.adaptedBuildTimeoutMs, 30_000);
  assert.equal(timeoutRes.adaptiveTimeoutHistory.length, 2);

  // 3. Exhausted adaptive timeouts -> settles to distinct BUILD_TIMEOUT_EXHAUSTED (never misclassified as code failure)
  const exhaustedRes = await runDynamicRemediationLoop({
    repoDir,
    appName: 'hung-service',
    ecosystem: 'java-maven',
    buildTimeoutMs: 5_000,
    maxAdaptiveTimeoutRetries: 2,
    activeCves: [{ cveId: 'CVE-2026-2201', packageKey: 'org.yaml:snakeyaml', installedVersion: '1.33', targetVersion: '2.2' }],
    initialBuildResult: { passed: false, timedOut: true, exitCode: 124, error: 'Process timed out after 5000ms' },
    buildProbe: async () => ({ passed: false, timedOut: true, exitCode: 124, error: 'Process timed out' })
  });
  assert.equal(exhaustedRes.recovered, false);
  assert.equal(exhaustedRes.buildStatus, 'BUILD_TIMEOUT_EXHAUSTED');

  fs.rmSync(tmp, { recursive: true, force: true });
});

test('v11: intelligent triage, strict external gate, single-flight parallel external coalescing & all 8 version/URL details', async () => {
  const packageKey = 'com.fasterxml.jackson.core:jackson-databind';

  // Case A: Internal Nexus ALREADY meets IQ advisory minimum -> ZERO external lookup, all external fields null!
  const internalSatisfied = reconcileFixWithNexus({
    ecosystem: 'java-maven',
    packageKey,
    installedVersion: '2.14.0',
    reliableFixedVersions: ['2.14.3'],
    internalFixedVersions: ['2.14.3'],
    nexusInfo: {
      queried: true,
      availableVersions: ['2.14.0', '2.14.2', '2.14.3', '2.17.2', '3.0.1'],
      quarantinedVersions: [],
      configuredRegistries: ['https://nexus.internal'],
      checkedRegistries: ['https://nexus.internal'],
      unreachableRegistries: [],
      allInternalRegistriesVerified: true
    },
    referenceDate: '2026-06-01'
  });
  assert.equal(internalSatisfied.selectedVersion, '2.17.2');
  assert.equal(internalSatisfied.internalMeetsAdvisoryRequirement, true);
  assert.equal(internalSatisfied.externalLookupTriggered, false);
  assert.equal(internalSatisfied.internalLatestMinorVersion, '2.17.2');
  assert.equal(internalSatisfied.internalLatestMajorVersion, '3.0.1');
  assert.equal(internalSatisfied.externalLatestMinorVersion, null);
  assert.equal(internalSatisfied.externalLatestMajorVersion, null);
  assert.equal(internalSatisfied.externalMinorPackageUrl, null);
  assert.equal(internalSatisfied.externalMajorPackageUrl, null);
  assert.equal(internalSatisfied.externalTierCategory, 'NONE');
  assert.ok(Array.isArray(internalSatisfied.triageReasoning) && internalSatisfied.triageReasoning.length >= 3);

  // Case B: Internal Nexus ONLY has older minor (2.14.2) & older major (3.0.0) that CANNOT satisfy IQ advisory 2.15.4!
  // Trigger external lookup via single-flight cache across 2 concurrent calls -> external endpoint hit ONLY ONCE!
  let publicRegistryFetchCount = 0;
  const mockFetch = async (url) => {
    const u = String(url);
    if (u.includes('repo1.maven.org')) {
      publicRegistryFetchCount += 1;
      return {
        ok: true,
        status: 200,
        text: async () =>
          '<metadata><versioning><versions><version>2.14.2</version><version>2.15.4</version><version>2.18.2</version><version>3.0.2</version></versions></versioning></metadata>'
      };
    }
    return { ok: false, status: 404, text: async () => 'Not Found' };
  };

  const internalGapNexusInfo = {
    queried: true,
    availableVersions: ['2.14.0', '2.14.2'],
    quarantinedVersions: ['2.15.4'],
    configuredRegistries: ['https://nexus.internal'],
    checkedRegistries: ['https://nexus.internal'],
    unreachableRegistries: [],
    allInternalRegistriesVerified: true
  };

  const baseRecon = reconcileFixWithNexus({
    ecosystem: 'java-maven',
    packageKey,
    installedVersion: '2.14.0',
    reliableFixedVersions: ['2.15.4'],
    internalFixedVersions: ['2.15.4'],
    nexusInfo: internalGapNexusInfo,
    referenceDate: '2026-06-01'
  });
  assert.equal(baseRecon.selectedVersion, null);
  assert.equal(baseRecon.internalMeetsAdvisoryRequirement, false);

  const sharedExtCache = new Map();
  const [finalA, finalB] = await Promise.all([
    finalizeExternalFixWithAllNexusDoubleCheck({
      reconciliation: baseRecon,
      ecosystem: 'java-maven',
      packageKey,
      installedVersion: '2.14.0',
      iqMinFixVersion: '2.15.4',
      internalIqVersions: ['2.15.4'],
      nexusInfo: internalGapNexusInfo,
      nexusUrls: ['https://nexus.internal'],
      allowExternalNetwork: true,
      fetchImpl: mockFetch,
      externalCache: sharedExtCache,
      referenceDate: '2026-06-01'
    }),
    finalizeExternalFixWithAllNexusDoubleCheck({
      reconciliation: baseRecon,
      ecosystem: 'java-maven',
      packageKey,
      installedVersion: '2.14.0',
      iqMinFixVersion: '2.15.4',
      internalIqVersions: ['2.15.4'],
      nexusInfo: internalGapNexusInfo,
      nexusUrls: ['https://nexus.internal'],
      allowExternalNetwork: true,
      fetchImpl: mockFetch,
      externalCache: sharedExtCache,
      referenceDate: '2026-06-01'
    })
  ]);

  // Single-flight deduplication proof: 2 concurrent callers triggered only 1 public registry request!
  assert.equal(publicRegistryFetchCount, 1);
  for (const res of [finalA, finalB]) {
    assert.equal(res.selectedVersion, null, 'External-only version MUST NEVER be auto-applied');
    assert.equal(res.externalFixRecordOnly, true);
    assert.equal(res.iqMinFixVersion, '2.15.4');
    assert.equal(res.internalLatestMinorVersion, '2.14.2');
    assert.equal(res.internalLatestMajorVersion, null);
    assert.equal(res.externalLatestMinorVersion, '2.18.2');
    assert.equal(res.externalLatestMajorVersion, '3.0.2');
    assert.equal(
      res.externalMinorPackageUrl,
      'https://central.sonatype.com/artifact/com.fasterxml.jackson.core/jackson-databind/2.18.2'
    );
    assert.equal(
      res.externalMajorPackageUrl,
      'https://central.sonatype.com/artifact/com.fasterxml.jackson.core/jackson-databind/3.0.2'
    );
    assert.equal(res.externalTierCategory, 'EXTERNAL_QUICK_WIN');
    assert.ok(Array.isArray(res.triageReasoning) && res.triageReasoning.length >= 4);
  }
});

test('v11: Separate quick-wins-external & track-D-external bundles, 7-sheet Excel workbook, SQLite Schema v14 & standalone opencode-kit parity', async () => {
  const tmp = makeTempDir('foss-v11-ext-');
  const workspaceOut = path.join(tmp, 'workspace');

  const findings = [
    {
      cveId: 'CVE-2026-1001',
      packageKey: 'org.apache.commons:commons-text',
      installedVersion: '1.9',
      targetVersion: '1.12.0',
      iqMinFixVersion: '1.10.0',
      internalLatestMinorVersion: '1.12.0',
      internalLatestMajorVersion: null,
      externalLatestMinorVersion: null,
      externalLatestMajorVersion: null,
      externalMinorPackageUrl: null,
      externalMajorPackageUrl: null,
      externalTierCategory: 'NONE',
      externalFixRecordOnly: false,
      track: TRACKS.MINOR_OR_PATCH_UPGRADE,
      severity: 'CRITICAL',
      status: 'EVIDENCE_READY',
      cleared: true,
      prReady: true
    },
    {
      cveId: 'CVE-2026-4001',
      packageKey: 'com.fasterxml.jackson.core:jackson-databind',
      installedVersion: '2.14.0',
      targetVersion: null,
      iqMinFixVersion: '2.15.4',
      internalLatestMinorVersion: '2.14.2',
      internalLatestMajorVersion: null,
      externalLatestMinorVersion: '2.18.2',
      externalLatestMajorVersion: '3.0.2',
      externalMinorPackageUrl: 'https://central.sonatype.com/artifact/com.fasterxml.jackson.core/jackson-databind/2.18.2',
      externalMajorPackageUrl: 'https://central.sonatype.com/artifact/com.fasterxml.jackson.core/jackson-databind/3.0.2',
      externalTierCategory: 'EXTERNAL_QUICK_WIN',
      externalFixRecordOnly: true,
      triageReasoning: [{ stage: 'EXTERNAL_RECORD_ONLY_GATE', decision: 'EXTERNAL_QUICK_WIN', detail: 'Internal max 2.14.2 < IQ min 2.15.4' }],
      track: TRACKS.NO_FIX_REMEDIATION_PLAN,
      severity: 'HIGH',
      status: 'PROPOSAL_READY',
      cleared: false,
      prReady: false
    },
    {
      cveId: 'CVE-2026-4002',
      packageKey: 'org.yaml:snakeyaml',
      installedVersion: '1.33',
      targetVersion: null,
      iqMinFixVersion: '2.0',
      internalLatestMinorVersion: '1.33',
      internalLatestMajorVersion: null,
      externalLatestMinorVersion: null,
      externalLatestMajorVersion: '2.3',
      externalMinorPackageUrl: null,
      externalMajorPackageUrl: 'https://central.sonatype.com/artifact/org.yaml/snakeyaml/2.3',
      externalTierCategory: 'EXTERNAL_TRACK_D_MAJOR',
      externalFixRecordOnly: true,
      track: TRACKS.NO_FIX_REMEDIATION_PLAN,
      severity: 'CRITICAL',
      status: 'PROPOSAL_READY',
      cleared: false,
      prReady: false
    }
  ];

  // 1. Tiered PR Packager emits separate `quick-wins-external/` and `track-D-external/` folders + dedicated Excel sheets
  const pkgRes = await buildTieredPrPackagesForRepo({
    repoUrl: 'https://github.internal/payments/fx-engine',
    repoSlug: 'fx-engine',
    ecosystem: 'java-maven',
    workspaceOutputRoot: workspaceOut,
    findings,
    baseFiles: { 'pom.xml': '<project></project>' },
    tier1Files: { 'pom.xml': '<project><!-- 1.12.0 --></project>' },
    tier1BuildStatus: 'BUILD_PASSED',
    tier2BuildStatus: 'NO_CHANGES_SKIPPED',
    tier3BuildStatus: 'BUILD_PASSED',
    compress: false
  });

  assert.equal(pkgRes.tiers.quickWinsExternal.folderName, 'quick-wins-external');
  assert.equal(pkgRes.tiers.quickWinsExternal.findingCount, 1);
  assert.equal(pkgRes.tiers.quickWinsExternal.recordOnly, true);
  assert.equal(pkgRes.tiers.quickWinsExternal.appliedToManifests, false);

  assert.equal(pkgRes.tiers.trackDExternal.folderName, 'track-D-external');
  assert.equal(pkgRes.tiers.trackDExternal.findingCount, 1);
  assert.equal(pkgRes.tiers.trackDExternal.recordOnly, true);
  assert.equal(pkgRes.tiers.trackDExternal.appliedToManifests, false);

  assert.equal(pkgRes.tiers.externalSummary.totalExternalFindings, 2);
  assert.equal(pkgRes.tiers.externalSummary.quickWinsExternalCount, 1);
  assert.equal(pkgRes.tiers.externalSummary.trackDExternalCount, 1);

  const qwExtReport = fs.readFileSync(path.join(pkgRes.workspaceOutputDir, 'quick-wins-external', 'QUICK_WINS_EXTERNAL_REPORT.md'), 'utf8');
  assert.ok(qwExtReport.includes('quick-wins-external'));
  assert.ok(qwExtReport.includes('CVE-2026-4001'));
  assert.ok(qwExtReport.includes('2.18.2'));
  assert.ok(qwExtReport.includes('https://central.sonatype.com/artifact/com.fasterxml.jackson.core/jackson-databind/2.18.2'));
  assert.ok(!qwExtReport.includes('CVE-2026-4002'), 'quick-wins-external MUST NOT leak Track D external items');

  const tdExtReport = fs.readFileSync(path.join(pkgRes.workspaceOutputDir, 'track-D-external', 'TRACK_D_EXTERNAL_REPORT.md'), 'utf8');
  assert.ok(tdExtReport.includes('track-D-external'));
  assert.ok(tdExtReport.includes('CVE-2026-4002'));
  assert.ok(tdExtReport.includes('2.3'));
  assert.ok(tdExtReport.includes('https://central.sonatype.com/artifact/org.yaml/snakeyaml/2.3'));
  assert.ok(!tdExtReport.includes('CVE-2026-4001'), 'track-D-external MUST NOT leak Quick Wins external items');

  // Both separate external folders contain dedicated table-format PR_DESCRIPTION.md and external-onboarding-manifest.json
  assert.ok(fs.existsSync(path.join(pkgRes.workspaceOutputDir, 'quick-wins-external', 'PR_DESCRIPTION.md')));
  assert.ok(fs.existsSync(path.join(pkgRes.workspaceOutputDir, 'quick-wins-external', 'external-onboarding-manifest.json')));
  assert.ok(fs.existsSync(path.join(pkgRes.workspaceOutputDir, 'track-D-external', 'PR_DESCRIPTION.md')));
  assert.ok(fs.existsSync(path.join(pkgRes.workspaceOutputDir, 'track-D-external', 'external-onboarding-manifest.json')));

  // Ensure Tier 1 package NEVER received any external version!
  const t1Patch = fs.readFileSync(path.join(pkgRes.workspaceOutputDir, 'tier-1-quick-wins', 'pr-package', 'changes.patch'), 'utf8');
  assert.ok(!t1Patch.includes('2.18.2') && !t1Patch.includes('3.0.2') && !t1Patch.includes('2.3'));

  // Inspect Excel workbook: 7 sheets including dedicated `quick-wins-external` and `track-D-external` worksheets
  assert.equal(pkgRes.excelSheets.length, 7);
  assert.ok(pkgRes.excelSheets.includes('quick-wins-external'));
  assert.ok(pkgRes.excelSheets.includes('track-D-external'));
  const xlsxEntries = inspectXlsxZipEntries(pkgRes.excelPath);
  const allSheetXml = Object.entries(xlsxEntries)
    .filter(([k]) => k.startsWith('xl/worksheets/'))
    .map(([, v]) => v)
    .join('\n');
  assert.ok(allSheetXml.includes('IQ Advisory Target Fixed'));
  assert.ok(allSheetXml.includes('Latest Minor (Internal)'));
  assert.ok(allSheetXml.includes('Latest Major (Internal)'));
  assert.ok(allSheetXml.includes('Latest Minor (External)'));
  assert.ok(allSheetXml.includes('Latest Major (External)'));
  assert.ok(allSheetXml.includes('External Minor URL (Record-Only)'));
  assert.ok(allSheetXml.includes('External Major URL (Record-Only)'));

  // 2. SQLite Ledger Schema v14 persists & returns all 8 version/URL columns + triage_reasoning_json
  const ledger = openCyberLedger(path.join(tmp, 'ledger'));
  try {
    ledger.upsertAppResult({
      runId: 'run-v11',
      snapshotDate: '2026-12-25',
      app: {
        applicationId: 'fx-engine',
        appName: 'fx-engine',
        gitRepoUrl: 'https://github.internal/payments/fx-engine',
        ecosystem: 'java-maven',
        buildStatus: 'BUILD_PASSED',
        buildVerified: true,
        findings
      }
    });
    const viewRows = ledger.db.prepare(`SELECT * FROM v_latest_app_findings WHERE finding_id = 'CVE-2026-4001'`).all();
    assert.equal(viewRows.length, 1);
    assert.equal(viewRows[0].installed_version, '2.14.0');
    assert.equal(viewRows[0].iq_min_fix_version, '2.15.4');
    assert.equal(viewRows[0].internal_latest_minor_version, '2.14.2');
    assert.equal(viewRows[0].external_latest_minor_version, '2.18.2');
    assert.equal(viewRows[0].external_latest_major_version, '3.0.2');
    assert.equal(viewRows[0].external_minor_package_url, 'https://central.sonatype.com/artifact/com.fasterxml.jackson.core/jackson-databind/2.18.2');
    assert.equal(viewRows[0].external_major_package_url, 'https://central.sonatype.com/artifact/com.fasterxml.jackson.core/jackson-databind/3.0.2');
    assert.equal(viewRows[0].external_tier_category, 'EXTERNAL_QUICK_WIN');
    assert.ok(String(viewRows[0].triage_reasoning_json || '').includes('EXTERNAL_RECORD_ONLY_GATE'));
  } finally {
    ledger.close();
  }

  // 3. Standalone opencode-kit parity: lite-triage + lite-package --tier quick-wins-external & --tier track-D-external
  const liteTriageOut = await runLiteTriage({
    rows: [
      {
        cveId: 'CVE-2026-4001',
        packageKey: 'com.fasterxml.jackson.core:jackson-databind',
        installedVersion: '2.14.0',
        internalFixedVersions: ['2.15.4'],
        iqMinFixVersion: '2.15.4',
        severity: 'HIGH'
      },
      {
        cveId: 'CVE-2026-4002',
        packageKey: 'org.yaml:snakeyaml',
        installedVersion: '1.33',
        internalFixedVersions: ['2.0'],
        iqMinFixVersion: '2.0',
        severity: 'CRITICAL'
      }
    ],
    ecosystem: 'java-maven',
    nexusUrls: ['https://nexus.internal'],
    enforceEol: false,
    fetchImpl: async (url) => {
      const u = String(url);
      if (u.includes('api.osv.dev')) {
        return {
          ok: true,
          status: 200,
          text: async () => JSON.stringify({ affected: [{ ranges: [{ events: [{ fixed: '2.15.4' }, { fixed: '2.18.2' }, { fixed: '3.0.2' }] }] }] })
        };
      }
      if (u.includes('snakeyaml') && u.includes('maven-metadata.xml')) {
        return { ok: true, status: 200, text: async () => '<metadata><versioning><versions><version>1.33</version></versions></versioning></metadata>' };
      }
      if (u.includes('maven-metadata.xml')) {
        return { ok: true, status: 200, text: async () => '<metadata><versioning><versions><version>2.14.0</version><version>2.14.2</version></versions></versioning></metadata>' };
      }
      return { ok: false, status: 404, text: async () => 'Not Found' };
    }
  });
  const lf = liteTriageOut.findings[0];
  assert.equal(lf.selectedVersion, null);
  assert.equal(lf.externalFixRecordOnly, true);
  assert.equal(lf.internalLatestMinorVersion, '2.14.2');
  assert.equal(lf.externalLatestMinorVersion, '2.18.2');
  assert.equal(lf.externalLatestMajorVersion, '3.0.2');
  assert.ok(lf.externalMinorPackageUrl.includes('2.18.2'));
  assert.ok(lf.externalMajorPackageUrl.includes('3.0.2'));
  assert.equal(lf.externalTierCategory, 'EXTERNAL_QUICK_WIN');
  assert.ok(Array.isArray(lf.triageReasoning) && lf.triageReasoning.length >= 2);

  // Mark second finding explicitly as EXTERNAL_TRACK_D_MAJOR to validate isolated export into `track-D-external/`
  liteTriageOut.findings[1].externalTierCategory = 'EXTERNAL_TRACK_D_MAJOR';
  liteTriageOut.findings[1].externalLatestMajorVersion = '2.3';
  liteTriageOut.findings[1].externalMajorPackageUrl = 'https://central.sonatype.com/artifact/org.yaml/snakeyaml/2.3';
  liteTriageOut.findings[1].externalFixRecordOnly = true;

  const liteTriageJsonPath = path.join(tmp, 'lite-triage.json');
  fs.writeFileSync(liteTriageJsonPath, JSON.stringify(liteTriageOut, null, 2), 'utf8');
  const liteWs = path.join(tmp, 'lite-ws');

  const litePkgQw = exportTierLite({
    repoDir: tmp,
    tier: 'quick-wins-external',
    outRoot: liteWs,
    triageJsonPath: liteTriageJsonPath
  });
  assert.equal(litePkgQw.ok, true);
  assert.equal(litePkgQw.tier, 'quick-wins-external');
  assert.equal(litePkgQw.recordOnly, true);
  assert.equal(litePkgQw.externalCount, 1);
  assert.ok(fs.existsSync(litePkgQw.onboardingPath));
  const liteRepQw = fs.readFileSync(litePkgQw.reportPath, 'utf8');
  assert.ok(liteRepQw.includes('2.18.2') && !liteRepQw.includes('CVE-2026-4002'));

  const litePkgTd = exportTierLite({
    repoDir: tmp,
    tier: 'track-D-external',
    outRoot: liteWs,
    triageJsonPath: liteTriageJsonPath
  });
  assert.equal(litePkgTd.ok, true);
  assert.equal(litePkgTd.tier, 'track-D-external');
  assert.equal(litePkgTd.recordOnly, true);
  assert.equal(litePkgTd.externalCount, 1);
  assert.ok(fs.existsSync(litePkgTd.onboardingPath));
  const liteRepTd = fs.readFileSync(litePkgTd.reportPath, 'utf8');
  assert.ok(liteRepTd.includes('CVE-2026-4002') && liteRepTd.includes('2.3') && !liteRepTd.includes('CVE-2026-4001'));

  fs.rmSync(tmp, { recursive: true, force: true });
});

test('v11: Polyglot dynamic build runtime adaptation (Node.js/npm, Python, .NET, Go, Rust, Ruby, PHP) & cached discovery', async () => {
  const tmp = makeTempDir('foss-v11-polyglot-');
  const nodesRoot = path.join(tmp, 'nodes');
  const node18 = createMockNodeHome(nodesRoot, 'v18.20.4');
  const node22 = createMockNodeHome(nodesRoot, 'v22.12.0');
  const pyRoot = path.join(tmp, 'pythons');
  const py310 = createMockPythonHome(pyRoot, '3.10.14');
  const py312 = createMockPythonHome(pyRoot, '3.12.7');

  clearRuntimeDiscoveryCache();

  // 1. Cached discovery returns identical memoized list on repeat calls & resets via clearRuntimeDiscoveryCache()
  const discoveredNodes1 = discoverInstalledNodeRuntimes({ scanDirs: [nodesRoot], env: {} });
  const discoveredNodes2 = discoverInstalledNodeRuntimes({ scanDirs: [nodesRoot], env: {} });
  assert.deepEqual(discoveredNodes1.map((n) => n.major), [18, 22]);
  assert.equal(discoveredNodes1, discoveredNodes2, 'In-process runtime discovery cache should memoize repeated lookups');
  clearRuntimeDiscoveryCache();
  const discoveredNodes3 = discoverInstalledNodeRuntimes({ scanDirs: [nodesRoot], env: {} });
  assert.notEqual(discoveredNodes1, discoveredNodes3, 'clearRuntimeDiscoveryCache() should invalidate cached entries');

  const discoveredPythons = discoverInstalledPythonRuntimes({ scanDirs: [pyRoot], env: {} });
  assert.deepEqual(discoveredPythons.map((p) => p.version), ['3.10', '3.12']);

  // 2. Repo-config resolution for Node.js/npm (.nvmrc & package.json engines.node) + User precedence
  const nodeRepo = path.join(tmp, 'portal-web');
  fs.mkdirSync(nodeRepo, { recursive: true });
  fs.writeFileSync(path.join(nodeRepo, 'package.json'), JSON.stringify({ name: 'portal-web', engines: { node: '>=22.0.0' } }), 'utf8');

  const beforeProcessNodeHome = process.env.NODE_HOME;
  const nodeSetup = resolveInternalToolchainSetup({
    repoDir: nodeRepo,
    ecosystem: 'node-npm',
    installedRuntimesByKind: { node: discoveredNodes3 },
    env: { PATH: '/usr/bin' }
  });
  assert.equal(nodeSetup.runtimeKind, 'node');
  assert.equal(nodeSetup.runtime.nodeMajor, 22);
  assert.equal(nodeSetup.runtime.nodePrecedenceSource, 'REPO_CONFIG');
  assert.equal(nodeSetup.scopedEnv.NODE_HOME, node22);
  assert.ok(nodeSetup.scopedEnv.PATH.includes(node22));
  assert.equal(process.env.NODE_HOME, beforeProcessNodeHome, 'Scoped env MUST NOT mutate global process.env');

  // User instruction overrides package.json engines.node
  const userNodeSetup = resolveInternalToolchainSetup({
    repoDir: nodeRepo,
    ecosystem: 'node-npm',
    userInstructions: 'Use Node 18 for legacy portal build',
    installedRuntimesByKind: { node: discoveredNodes3 },
    env: { PATH: '/usr/bin' }
  });
  assert.equal(userNodeSetup.runtime.nodeMajor, 18);
  assert.equal(userNodeSetup.runtime.nodePrecedenceSource, 'USER_INSTRUCTION');
  assert.equal(userNodeSetup.scopedEnv.NODE_HOME, node18);

  // 3. Zero-token dynamic runtime auto-switch inside runDynamicRemediationLoop for Node/npm EBADENGINE!
  let nodeSwitchSeen = null;
  const nodeLoopRes = await runDynamicRemediationLoop({
    repoDir: nodeRepo,
    appName: 'portal-web',
    ecosystem: 'node-npm',
    activeCves: [{ cveId: 'CVE-2026-5001', packageKey: 'axios', installedVersion: '1.6.0', targetVersion: '1.7.9' }],
    installedRuntimesByKind: { node: discoveredNodes3 },
    initialRuntimeEnv: selectBestMatchingRuntime({ runtimeKind: 'node', requiredVersion: '18', installedRuntimes: discoveredNodes3 }).scopedEnv,
    initialBuildResult: {
      passed: false,
      exitCode: 1,
      error: 'npm WARN EBADENGINE Unsupported engine { package: "vite@6.0.0", required: { node: ">=22.0.0" }, current: { node: "v18.20.4" } }\nThe engine "node" is incompatible with this module. Expected version ">=22.0.0".'
    },
    buildProbe: async (meta) => {
      nodeSwitchSeen = meta;
      assert.equal(meta.action, 'PIVOT_SWITCH_BUILD_RUNTIME');
      assert.equal(meta.switchedRuntimeKind, 'node');
      assert.equal(meta.switchedRuntimeVersion, '22');
      assert.equal(meta.runtimeEnv?.NODE_HOME, node22);
      return { passed: true, exitCode: 0, output: 'Tests: 18 passed, 18 total' };
    }
  });
  assert.equal(nodeLoopRes.recovered, true);
  assert.equal(nodeLoopRes.buildStatus, 'BUILD_PASSED_AFTER_RUNTIME_SWITCH');
  assert.equal(nodeLoopRes.recoveredBy, 'DYNAMIC_RUNTIME_SWITCH_NODE_22');
  assert.equal(nodeLoopRes.selectedRuntime?.runtimeKind, 'node');
  assert.equal(nodeLoopRes.selectedRuntime?.version, '22');
  assert.equal(nodeSwitchSeen?.runtimeEnv?.NODE_HOME, node22);

  // 4. Python dynamic runtime auto-switch inside runDynamicRemediationLoop
  const pyRepo = path.join(tmp, 'ml-scorer');
  fs.mkdirSync(pyRepo, { recursive: true });
  const pyLoopRes = await runDynamicRemediationLoop({
    repoDir: pyRepo,
    appName: 'ml-scorer',
    ecosystem: 'python-pip',
    activeCves: [{ cveId: 'CVE-2026-5002', packageKey: 'urllib3', installedVersion: '2.1.0', targetVersion: '2.2.3' }],
    installedRuntimesByKind: { python: discoveredPythons },
    initialRuntimeEnv: selectBestMatchingRuntime({ runtimeKind: 'python', requiredVersion: '3.10', installedRuntimes: discoveredPythons }).scopedEnv,
    initialBuildResult: {
      passed: false,
      exitCode: 1,
      error: 'ERROR: Package foo requires a different Python: 3.10.14 not in ">=3.12"'
    },
    buildProbe: async (meta) => {
      assert.equal(meta.action, 'PIVOT_SWITCH_BUILD_RUNTIME');
      assert.equal(meta.switchedRuntimeKind, 'python');
      assert.equal(meta.runtimeEnv?.PYTHON_HOME, py312);
      return { passed: true, exitCode: 0, output: '9 passed in 0.42s' };
    }
  });
  assert.equal(pyLoopRes.recovered, true);
  assert.equal(pyLoopRes.buildStatus, 'BUILD_PASSED_AFTER_RUNTIME_SWITCH');
  assert.equal(pyLoopRes.recoveredBy, 'DYNAMIC_RUNTIME_SWITCH_PYTHON_3.12');
  assert.notEqual(py310, py312);

  // 5. Polyglot mismatch classifiers across .NET, Go, Rust, Ruby, PHP & scoped Rust toolchain env
  const mmDotnet = detectRuntimeMismatchFromBuildLog('error NETSDK1045: The current .NET SDK does not support targeting .NET 9.0.');
  assert.equal(mmDotnet.mismatched, true);
  assert.equal(mmDotnet.runtimeKind, 'dotnet');
  assert.equal(mmDotnet.requiredVersion, '9.0');

  const mmGo = detectRuntimeMismatchFromBuildLog('go: go.mod requires go >= 1.23 (running go 1.21.5)');
  assert.equal(mmGo.mismatched, true);
  assert.equal(mmGo.runtimeKind, 'go');
  assert.equal(mmGo.requiredVersion, '1.23');

  const mmRust = detectRuntimeMismatchFromBuildLog('error: package `foo v2.0.0` cannot be built because it requires rustc 1.82 or newer');
  assert.equal(mmRust.mismatched, true);
  assert.equal(mmRust.runtimeKind, 'rust');
  assert.equal(mmRust.requiredVersion, '1.82');
  const rustSel = selectBestMatchingRuntime({ runtimeKind: 'rust', requiredVersion: mmRust.requiredVersion });
  assert.equal(rustSel.matched, true);
  assert.equal(rustSel.scopedEnv.RUSTUP_TOOLCHAIN, '1.82');

  const mmRuby = detectRuntimeMismatchFromBuildLog('Your Ruby version is 3.0.6, but your Gemfile specified 3.2.2');
  assert.equal(mmRuby.mismatched, true);
  assert.equal(mmRuby.runtimeKind, 'ruby');
  assert.equal(mmRuby.requiredVersion, '3.2');

  const mmPhp = detectRuntimeMismatchFromBuildLog('Root composer.json requires php >=8.2 but your php version (8.0.30) does not satisfy that requirement.');
  assert.equal(mmPhp.mismatched, true);
  assert.equal(mmPhp.runtimeKind, 'php');
  assert.equal(mmPhp.requiredVersion, '8.2');

  // 6. Standalone opencode-kit lite-gate polyglot mismatch detection parity
  const liteNodeMm = detectRuntimeMismatchLite('The engine "node" is incompatible with this module. Expected version ">=22.0.0".');
  assert.equal(liteNodeMm.mismatched, true);
  assert.equal(liteNodeMm.runtimeKind, 'node');
  assert.equal(liteNodeMm.requiredVersion, '22');

  const litePyMm = detectRuntimeMismatchLite('ERROR: requires a different Python: 3.10 not in ">=3.12"');
  assert.equal(litePyMm.mismatched, true);
  assert.equal(litePyMm.runtimeKind, 'python');
  assert.equal(litePyMm.requiredVersion, '3.12');

  fs.rmSync(tmp, { recursive: true, force: true });
});

test('v11: Contention-free multi-Nexus triage (per-origin semaphores, EWMA health, isolated circuits, URL affinity, quarantine union) & multi-Nexus build overlays', async () => {
  const tmp = makeTempDir('foss-v11-multinexus-');
  resetMultiNexusOriginHealth();
  resetLiteOriginHealth();

  try {
    // 1. Ecosystem-aware URL affinity skips foreign-typed Nexus paths while keeping generic/multi-format hosts
    const mixedUrls = [
      'https://nexus-hk.internal/repository/maven-public',
      'https://nexus-sg.internal/repository/npm-group',
      'https://artifactory.internal/artifactory/api/pypi/pypi-local',
      'https://nexus-global.internal'
    ];
    const mavenFiltered = filterAndRankRegistriesForEcosystem(mixedUrls, 'java-maven');
    assert.ok(mavenFiltered.includes('https://nexus-hk.internal/repository/maven-public'));
    assert.ok(mavenFiltered.includes('https://nexus-global.internal'));
    assert.ok(!mavenFiltered.includes('https://nexus-sg.internal/repository/npm-group'));
    assert.ok(!mavenFiltered.includes('https://artifactory.internal/artifactory/api/pypi/pypi-local'));

    const npmFiltered = filterAndRankRegistriesForEcosystem(mixedUrls, 'node-npm');
    assert.ok(npmFiltered.includes('https://nexus-sg.internal/repository/npm-group'));
    assert.ok(npmFiltered.includes('https://nexus-global.internal'));
    assert.ok(!npmFiltered.includes('https://nexus-hk.internal/repository/maven-public'));

    // 2. Per-origin bounded semaphore (maxPerOrigin=2) prevents socket floods while allowing full cross-origin parallelism!
    const inFlightByOrigin = new Map();
    const peakByOrigin = new Map();
    let totalInFlight = 0;
    let peakTotalInFlight = 0;
    const semFetch = async (url) => {
      const origin = new URL(url).origin;
      const cur = (inFlightByOrigin.get(origin) || 0) + 1;
      inFlightByOrigin.set(origin, cur);
      peakByOrigin.set(origin, Math.max(peakByOrigin.get(origin) || 0, cur));
      totalInFlight += 1;
      peakTotalInFlight = Math.max(peakTotalInFlight, totalInFlight);
      await new Promise((r) => setTimeout(r, 15));
      inFlightByOrigin.set(origin, inFlightByOrigin.get(origin) - 1);
      totalInFlight -= 1;
      if (String(url).includes('/service/rest/v1/search')) {
        return { ok: false, status: 404, text: async () => 'Not Found' };
      }
      return {
        ok: true,
        status: 200,
        text: async () => '<metadata><versioning><versions><version>1.0.0</version><version>1.2.0</version></versions></versioning></metadata>'
      };
    };

    const batchPkgs = Array.from({ length: 6 }, (_, i) => ({ packageKey: `com.corp:svc-${i}`, ecosystem: 'java-maven' }));
    await queryNexusAvailableVersionsBatch(batchPkgs, {
      concurrency: 6,
      maxPerOrigin: 2,
      ecosystem: 'java-maven',
      nexusUrls: ['https://nexus-a.internal/repository/maven-public', 'https://nexus-b.internal/repository/maven-public'],
      fetchImpl: semFetch,
      cache: new Map(),
      cacheDir: null
    });
    assert.ok((peakByOrigin.get('https://nexus-a.internal') || 0) <= 2, 'Origin A must never exceed maxPerOrigin=2');
    assert.ok((peakByOrigin.get('https://nexus-b.internal') || 0) <= 2, 'Origin B must never exceed maxPerOrigin=2');
    assert.ok(peakTotalInFlight >= 3, `Expected cross-origin parallelism >= 3 (got ${peakTotalInFlight})`);

    // 3. Per-origin isolated circuit breaker + fail-safe quarantine union + versionRegistryMap provenance
    resetMultiNexusOriginHealth();
    let deadHits = 0;
    const circuitFetch = async (url) => {
      const u = String(url);
      if (u.startsWith('https://nexus-dead.internal')) {
        deadHits += 1;
        return { ok: false, status: 503, text: async () => 'Service Unavailable' };
      }
      if (u.includes('/service/rest/v1/search')) {
        if (u.startsWith('https://nexus-hk.internal')) {
          return {
            ok: true,
            status: 200,
            text: async () => JSON.stringify({ items: [{ version: '2.16.0', quarantined: true }, { version: '2.15.4' }] })
          };
        }
        return {
          ok: true,
          status: 200,
          text: async () => JSON.stringify({ items: [{ version: '2.16.0' }, { version: '2.17.2' }] })
        };
      }
      return { ok: false, status: 404, text: async () => '' };
    };

    // 3 consecutive queries fail on nexus-dead.internal -> opens ONLY nexus-dead.internal circuit!
    for (let i = 0; i < 3; i++) {
      await queryNexusAvailableVersions({
        ecosystem: 'java-maven',
        packageKey: `com.test:trip-${i}`,
        nexusUrls: ['https://nexus-dead.internal/repository/maven-public', 'https://nexus-hk.internal/repository/maven-public'],
        fetchImpl: circuitFetch,
        maxAttempts: 1,
        cache: new Map(),
        cacheDir: null
      });
    }
    const deadHitsAfterTrip = deadHits;
    const healthSnap = getMultiNexusHealthSnapshot();
    assert.equal(healthSnap['https://nexus-dead.internal']?.circuitOpen, true, 'Degraded origin must open its own circuit');
    assert.equal(healthSnap['https://nexus-hk.internal']?.circuitOpen, false, 'Healthy origin must remain unaffected');

    // 4th query skips nexus-dead.internal instantly (0 additional HTTP calls to dead origin!), honors quarantine union across HK+SG,
    // selects 2.17.2 from SG, records selectedRegistryUrl, and keeps allInternalRegistriesVerified=false (fail-safe)!
    const q4 = await queryNexusAvailableVersions({
      ecosystem: 'java-maven',
      packageKey: 'com.fasterxml.jackson.core:jackson-databind',
      nexusUrls: [
        'https://nexus-dead.internal/repository/maven-public',
        'https://nexus-hk.internal/repository/maven-public',
        'https://nexus-sg.internal/repository/maven-public'
      ],
      fetchImpl: circuitFetch,
      maxAttempts: 1,
      cache: new Map(),
      cacheDir: null
    });
    assert.equal(deadHits, deadHitsAfterTrip, 'Open per-origin circuit must fast-skip dead mirror with 0 extra HTTP requests');
    assert.equal(q4.allInternalRegistriesVerified, false, 'Skipped open-circuit mirror must keep allInternalRegistriesVerified=false (fail-safe!)');
    assert.ok(q4.quarantinedVersions.includes('2.16.0'), 'Fail-safe quarantine union must block 2.16.0 quarantined on HK even though SG listed it');
    assert.ok(!q4.availableVersions.includes('2.16.0'));
    assert.ok(q4.availableVersions.includes('2.17.2'));
    assert.deepEqual(q4.versionRegistryMap['2.17.2'], ['https://nexus-sg.internal/repository/maven-public']);

    const recon = reconcileFixWithNexus({
      ecosystem: 'java-maven',
      packageKey: 'com.fasterxml.jackson.core:jackson-databind',
      installedVersion: '2.14.0',
      reliableFixedVersions: ['2.15.4'],
      internalFixedVersions: ['2.15.4'],
      nexusInfo: q4,
      referenceDate: '2026-06-01'
    });
    assert.equal(recon.selectedVersion, '2.17.2');
    assert.equal(recon.selectedRegistryUrl, 'https://nexus-sg.internal/repository/maven-public');
    assert.deepEqual(recon.winningRegistryUrls, ['https://nexus-sg.internal/repository/maven-public']);

    // 4. Contention-Free Multi-Nexus Build Overlays (Core Harness)
    const mavenRepoDir = path.join(tmp, 'mvn-app');
    fs.mkdirSync(mavenRepoDir, { recursive: true });
    const mvnOverlay = buildMultiNexusBuildOverlay({
      ecosystem: 'java-maven',
      repoDir: mavenRepoDir,
      internalNexusUrls: ['https://nexus-hk.internal/repository/maven-public', 'https://nexus-sg.internal/repository/maven-public', 'https://repo1.maven.org/maven2'],
      winningRegistryUrls: ['https://nexus-sg.internal/repository/maven-public']
    });
    assert.equal(mvnOverlay.applied, true);
    assert.equal(mvnOverlay.primaryRegistryUrl, 'https://nexus-sg.internal/repository/maven-public', 'Winning registry must be placed first!');
    assert.ok(!mvnOverlay.orderedRegistries.some((u) => u.includes('repo1.maven.org')), 'Public registries must be excluded from internal build overlay');
    assert.ok(mvnOverlay.extraMavenArgs.includes('-Daether.enhancedLocalRepository.splitRemoteRepository=true'));
    assert.ok(mvnOverlay.ephemeralConfigPath && fs.existsSync(mvnOverlay.ephemeralConfigPath));
    const settingsXml = fs.readFileSync(mvnOverlay.ephemeralConfigPath, 'utf8');
    assert.ok(settingsXml.indexOf('nexus-sg.internal') < settingsXml.indexOf('nexus-hk.internal'));

    // Tier-1 User Instruction precedence: when user passes -s /corp/user-settings.xml, NEVER overwrite it!
    const mvnUserOverlay = buildMultiNexusBuildOverlay({
      ecosystem: 'java-maven',
      repoDir: mavenRepoDir,
      internalNexusUrls: ['https://nexus-hk.internal/repository/maven-public', 'https://nexus-sg.internal/repository/maven-public'],
      userMavenSettingsPath: '/corp/user-settings.xml'
    });
    assert.equal(mvnUserOverlay.ephemeralConfigPath, null);
    assert.ok(!mvnUserOverlay.extraMavenArgs.includes('-s'));
    assert.ok(mvnUserOverlay.extraMavenArgs.includes('-Daether.enhancedLocalRepository.splitRemoteRepository=true'));

    // Python / Node / Go / .NET multi-Nexus scoped build overlays
    const pyOverlay = buildMultiNexusBuildOverlay({
      ecosystem: 'python-pip',
      internalNexusUrls: ['https://pypi-hk.internal/simple', 'https://pypi-sg.internal/simple'],
      winningRegistryUrls: ['https://pypi-sg.internal/simple']
    });
    assert.equal(pyOverlay.extraEnv.PIP_INDEX_URL, 'https://pypi-sg.internal/simple');
    assert.equal(pyOverlay.extraEnv.PIP_EXTRA_INDEX_URL, 'https://pypi-hk.internal/simple');
    assert.equal(pyOverlay.extraEnv.UV_INDEX_URL, 'https://pypi-sg.internal/simple');

    const goOverlay = buildMultiNexusBuildOverlay({
      ecosystem: 'go-mod',
      internalNexusUrls: ['https://goproxy-hk.internal', 'https://goproxy-sg.internal'],
      winningRegistryUrls: ['https://goproxy-sg.internal']
    });
    assert.equal(goOverlay.extraEnv.GOPROXY, 'https://goproxy-sg.internal,https://goproxy-hk.internal,off');

    const dotnetOverlay = buildMultiNexusBuildOverlay({
      ecosystem: 'dotnet-nuget',
      repoDir: mavenRepoDir,
      internalNexusUrls: ['https://nuget-hk.internal/v3/index.json', 'https://nuget-sg.internal/v3/index.json'],
      winningRegistryUrls: ['https://nuget-sg.internal/v3/index.json']
    });
    assert.ok(dotnetOverlay.ephemeralConfigPath && fs.existsSync(dotnetOverlay.ephemeralConfigPath));
    assert.ok(fs.readFileSync(dotnetOverlay.ephemeralConfigPath, 'utf8').includes('<clear />'));

    // 5. Standalone opencode-kit Multi-Nexus Parity (`lite-triage.mjs` + `lite-runtime.mjs`)
    const liteAff = filterAndRankLiteRegistries(mixedUrls, 'java-maven');
    assert.ok(liteAff.includes('https://nexus-hk.internal/repository/maven-public') && !liteAff.includes('https://nexus-sg.internal/repository/npm-group'));
    const liteTri = await runLiteTriage({
      rows: [{ cveId: 'CVE-2026-7777', packageKey: 'org.apache.commons:commons-text', installedVersion: '1.9', internalFixedVersions: ['1.10.0'], severity: 'HIGH' }],
      ecosystem: 'java-maven',
      nexusUrls: ['https://nexus-a.internal/repository/maven-public', 'https://nexus-b.internal/repository/maven-public'],
      enforceEol: false,
      enforceCooldown: false,
      fetchImpl: async (url) => {
        if (String(url).startsWith('https://nexus-a.internal')) {
          return { ok: true, status: 200, text: async () => '<metadata><versioning><versions><version>1.9</version></versions></versioning></metadata>' };
        }
        return { ok: true, status: 200, text: async () => '<metadata><versioning><versions><version>1.9</version><version>1.12.0</version></versions></versioning></metadata>' };
      }
    });
    assert.equal(liteTri.findings[0].selectedVersion, '1.12.0');
    assert.equal(liteTri.findings[0].selectedRegistryUrl, 'https://nexus-b.internal/repository/maven-public');

    const liteGoOverlay = buildMultiNexusBuildOverlayLite({
      ecosystem: 'go-mod',
      internalNexusUrls: ['https://goproxy-a.internal', 'https://goproxy-b.internal'],
      winningRegistryUrls: ['https://goproxy-b.internal']
    });
    assert.equal(liteGoOverlay.extraEnv.GOPROXY, 'https://goproxy-b.internal,https://goproxy-a.internal,off');
  } finally {
    resetMultiNexusOriginHealth();
    resetLiteOriginHealth();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
