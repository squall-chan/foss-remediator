import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import zlib from 'node:zlib';

import { buildMultiNexusBuildOverlay } from '../lib/build-accelerator.mjs';
import { explainBuildOutcomeConcise } from '../lib/build-failure-explainer.mjs';
import {
  BLOCKER_CATEGORIES,
  EFFORT_TIERS,
  classifyFindingEffortAndBlocker
} from '../lib/executive-metrics.mjs';
import {
  exportExecutivePortfolioExcel,
  sanitizeValidFindings
} from '../lib/excel-exporter.mjs';
import {
  openCyberLedger,
  renderAppVulnerabilityBreakdownMarkdown
} from '../lib/ledger-store.mjs';
import { validateMarkdownFormat } from '../lib/markdown-lint.mjs';
import {
  discoverInternalRegistryUrls,
  extractScopedNpmRegistries,
  parseNexusUrls
} from '../lib/nexus-registry.mjs';
import {
  aggregatePortfolioResults,
  defaultAppWorker,
  writeExecutivePortfolioSummary
} from '../lib/portfolio-orchestrator.mjs';
import { resolveInternalToolchainSetup } from '../lib/runtime-resolver.mjs';
import { TRACKS } from '../lib/state-machine.mjs';
import { buildTieredPrPackagesForRepo } from '../lib/tiered-pr-packager.mjs';

function makeTmpDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function readZipEntryTexts(zipPath) {
  const buf = fs.readFileSync(zipPath);
  const out = {};
  let offset = 0;
  while (offset + 30 < buf.length && buf.readUInt32LE(offset) === 0x04034b50) {
    const method = buf.readUInt16LE(offset + 8);
    const compLen = buf.readUInt32LE(offset + 18);
    const nameLen = buf.readUInt16LE(offset + 26);
    const extraLen = buf.readUInt16LE(offset + 28);
    const nameStart = offset + 30;
    const name = buf.toString('utf8', nameStart, nameStart + nameLen);
    const dataStart = nameStart + nameLen + extraLen;
    const raw = buf.subarray(dataStart, dataStart + compLen);
    out[name] = method === 8 ? zlib.inflateRawSync(raw).toString('utf8') : raw.toString('utf8');
    offset = dataStart + compLen;
  }
  return out;
}

test('v18-1: Zero-noise /workspace/{repoSlug} emits ONLY when true patches are applied, strips empty findings, omits empty tiers, and clearly shows No findings per repo', async () => {
  const tmp = makeTmpDir('foss-v18-zero-noise-');
  const wsRoot = path.join(tmp, 'workspace');
  const execOut = path.join(tmp, 'exec');
  const ledgerDir = path.join(tmp, 'ledger');

  try {
    // 1. Repo with 0 findings -> MUST NOT create /workspace/{repoSlug} folder, reports, Excel, or archive!
    const cleanPkg = await buildTieredPrPackagesForRepo({
      repoUrl: 'https://git.internal/bank/clean-service.git',
      ecosystem: 'java-maven',
      workspaceOutputRoot: wsRoot,
      findings: [],
      compress: true
    });
    assert.equal(cleanPkg.emitted, false);
    assert.equal(cleanPkg.skippedReason, 'NO_FINDINGS');
    assert.equal(cleanPkg.workspaceOutputDir, null);
    assert.equal(cleanPkg.findingsCount, 0);
    assert.equal(cleanPkg.truePatchesAppliedCount, 0);
    assert.equal(fs.existsSync(path.join(wsRoot, cleanPkg.repoSlug)), false, '0-finding repo must NOT create /workspace/{repoSlug}');

    // 2. Repo with ONLY blank/empty stub findings -> sanitized to 0 findings, NEVER creates empty reports!
    const stubOnlyPkg = await buildTieredPrPackagesForRepo({
      repoUrl: 'https://git.internal/bank/stub-noise.git',
      ecosystem: 'node-npm',
      workspaceOutputRoot: wsRoot,
      findings: [null, {}, { cveId: '', packageKey: '' }, { cveId: '-', packageKey: 'UNKNOWN' }, { cveId: 'UNKNOWN', packageKey: '' }],
      compress: false
    });
    assert.equal(stubOnlyPkg.emitted, false);
    assert.equal(stubOnlyPkg.skippedReason, 'NO_FINDINGS');
    assert.equal(fs.existsSync(path.join(wsRoot, stubOnlyPkg.repoSlug)), false);

    // 3. Repo WITH findings (Track E no-fix) but 0 true patches applied -> MUST NOT create noisy /workspace/{repoSlug}!
    const noPatchPkg = await buildTieredPrPackagesForRepo({
      repoUrl: 'https://git.internal/bank/unpatched-eol.git',
      ecosystem: 'java-maven',
      workspaceOutputRoot: wsRoot,
      findings: [
        {
          cveId: 'CVE-2015-5262',
          packageKey: 'commons-httpclient:commons-httpclient',
          installedVersion: '3.1',
          targetVersion: null,
          severity: 'HIGH',
          track: TRACKS.NO_FIX_REMEDIATION_PLAN,
          status: 'PROPOSAL_READY'
        }
      ],
      baseFiles: { 'pom.xml': '<project><version>1.0.0</version></project>' },
      tier1Files: { 'pom.xml': '<project><version>1.0.0</version></project>' }, // identical = 0 true diff!
      compress: false
    });
    assert.equal(noPatchPkg.emitted, false, 'Identical unchanged file must NOT count as a true patch');
    assert.equal(noPatchPkg.skippedReason, 'NO_TRUE_PATCHES_APPLIED');
    assert.equal(noPatchPkg.workspaceOutputDir, null);
    assert.equal(noPatchPkg.truePatchesAppliedCount, 0);
    assert.equal(fs.existsSync(path.join(wsRoot, noPatchPkg.repoSlug)), false, '0-true-patch repo must NOT create /workspace/{repoSlug}');

    // 4. Repo WITH a real Tier-1 patch ONLY -> emits ONLY tier-1-quick-wins/, omitting empty Tier 2/3/external noise folders!
    const tier1OnlyPkg = await buildTieredPrPackagesForRepo({
      repoUrl: 'https://git.internal/bank/tier1-patched-app.git',
      ecosystem: 'java-maven',
      workspaceOutputRoot: wsRoot,
      findings: [
        {
          cveId: 'CVE-2022-42889',
          packageKey: 'org.apache.commons:commons-text',
          installedVersion: '1.9',
          targetVersion: '1.12.0',
          severity: 'CRITICAL',
          track: TRACKS.MINOR_OR_PATCH_UPGRADE,
          status: 'EVIDENCE_READY',
          cleared: true
        },
        { cveId: '', packageKey: '' } // must be stripped before reports/Excel!
      ],
      baseFiles: { 'pom.xml': '<project><version>1.9</version></project>' },
      tier1Files: { 'pom.xml': '<project><version>1.12.0</version></project>' },
      tier1BuildProbe: async () => ({ passed: true, exitCode: 0, output: 'Tests run: 4, Failures: 0' }),
      compress: false
    });
    assert.equal(tier1OnlyPkg.emitted, true);
    assert.equal(tier1OnlyPkg.findingsCount, 1);
    assert.deepEqual(tier1OnlyPkg.materializedTiers, ['tier-1-quick-wins']);
    assert.equal(tier1OnlyPkg.accuracyAudit.passed, true, `Accuracy audit failed: ${JSON.stringify(tier1OnlyPkg.accuracyAudit.violations)}`);
    assert.ok(tier1OnlyPkg.accuracyAudit.checks.some((c) => c.check === 'NO_EMPTY_TIER_NOISE' && c.passed));
    assert.ok(fs.existsSync(path.join(tier1OnlyPkg.workspaceOutputDir, 'tier-1-quick-wins', 'TIER_1_QUICK_WINS_REPORT.md')));
    assert.equal(fs.existsSync(path.join(tier1OnlyPkg.workspaceOutputDir, 'tier-2-track-d-major')), false, 'Empty Tier 2 folder must NOT exist');
    assert.equal(fs.existsSync(path.join(tier1OnlyPkg.workspaceOutputDir, 'tier-3-track-e-nofix-eol')), false, 'Empty Tier 3 folder must NOT exist');
    assert.equal(fs.existsSync(path.join(tier1OnlyPkg.workspaceOutputDir, 'quick-wins-external')), false, 'Empty quick-wins-external must NOT exist');
    assert.equal(fs.existsSync(path.join(tier1OnlyPkg.workspaceOutputDir, 'track-D-external')), false, 'Empty track-D-external must NOT exist');

    // 5. Executive Summary, Excel & SQLite clearly show "No findings" per clean repo and strip empty findings!
    assert.equal(sanitizeValidFindings([{ cveId: 'CVE-2022-42889', packageKey: 'a:b' }, {}, { cveId: '' }]).length, 1);
    const appResults = [
      {
        repoUrl: 'https://git.internal/bank/clean-service.git',
        appName: 'clean-service',
        ecosystem: 'java-maven',
        status: 'COMPLETED',
        buildStatus: 'BUILD_PASSED',
        buildVerified: true,
        durationMs: 120,
        tieredPrPackage: cleanPkg,
        cves: [{ cveId: '', packageKey: '' }] // empty stub must be sanitized away -> 0 findings!
      },
      {
        repoUrl: 'https://git.internal/bank/unpatched-eol.git',
        appName: 'unpatched-eol',
        ecosystem: 'java-maven',
        status: 'COMPLETED',
        buildStatus: 'BUILD_PASSED',
        buildVerified: true,
        durationMs: 200,
        tieredPrPackage: noPatchPkg,
        cves: [
          {
            cveId: 'CVE-2015-5262',
            packageKey: 'commons-httpclient:commons-httpclient',
            installedVersion: '3.1',
            targetVersion: null,
            severity: 'HIGH',
            track: TRACKS.NO_FIX_REMEDIATION_PLAN,
            status: 'PROPOSAL_READY',
            cleared: false
          }
        ]
      }
    ];
    const metrics = aggregatePortfolioResults(appResults, { runId: 'run-v18', concurrency: 2, durationMs: 320 });
    assert.equal(metrics.totalCves, 1, 'Empty stub finding must be excluded from totalCves');
    const summaryOut = writeExecutivePortfolioSummary(execOut, metrics);
    const execMd = fs.readFileSync(summaryOut.executiveSummaryPath, 'utf8');
    assert.equal(validateMarkdownFormat(execMd).valid, true);
    assert.match(execMd, /clean-service.*No findings/i, 'Executive summary must clearly show No findings for clean-service');
    assert.match(execMd, /unpatched-eol.*No PR package \(0 patches applied\)/i);

    const xlPath = path.join(execOut, 'test-exec.xlsx');
    exportExecutivePortfolioExcel(xlPath, metrics);
    const xlEntries = readZipEntryTexts(xlPath);
    const rollupXml = Object.entries(xlEntries)
      .filter(([k]) => k.startsWith('xl/worksheets/'))
      .map(([, v]) => v)
      .join('\n');
    assert.ok(rollupXml.includes('No findings'), 'Excel rollup must clearly display No findings');
    assert.ok(rollupXml.includes('No PR package (0 true patches applied)'));

    const ledger = openCyberLedger(ledgerDir);
    try {
      ledger.upsertAppResult({
        runId: 'run-v18',
        snapshotDate: '2026-12-26',
        app: {
          applicationId: 'clean-service',
          appName: 'clean-service',
          gitRepoUrl: 'https://git.internal/bank/clean-service.git',
          ecosystem: 'java-maven',
          buildStatus: 'BUILD_PASSED',
          buildVerified: true,
          findings: [{ cveId: '', packageKey: '' }]
        }
      });
      const breakdown = ledger.queryAppVulnerabilityBreakdown({ snapshotDate: '2026-12-26', includeFindings: true });
      assert.equal(breakdown.portfolioTotals.totalFindings, 0, 'SQLite ledger must NEVER persist blank/empty findings');
      const mdBreakdown = renderAppVulnerabilityBreakdownMarkdown(breakdown);
      assert.match(mdBreakdown, /No findings/i, 'SQLite markdown breakdown must clearly show No findings for clean repo');
    } finally {
      ledger.close();
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('v18-2: Baseline Nexus 403 quarantine is NOT treated as pending — applying Tier-1 patch directly unblocks it (including unreachable artifacts)', async () => {
  const tmp = makeTmpDir('foss-v18-quarantine-unblock-');
  const repoDir = path.join(tmp, 'quarantined-app');
  const wsRoot = path.join(tmp, 'workspace');

  try {
    fs.mkdirSync(path.join(repoDir, 'src', 'main', 'java', 'com', 'bank'), { recursive: true });
    fs.mkdirSync(path.join(repoDir, 'src', 'test', 'java', 'com', 'bank'), { recursive: true });
    fs.writeFileSync(
      path.join(repoDir, 'pom.xml'),
      `<project>
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.bank</groupId>
  <artifactId>quarantined-app</artifactId>
  <version>1.0.0</version>
  <dependencies>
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
    // Note: App does NOT directly call StringSubstitutor — even if static reachability leans OpenVEX,
    // baseline 403 quarantine MUST promote to Tier-1 Minor upgrade to unblock the build!
    fs.writeFileSync(
      path.join(repoDir, 'src', 'main', 'java', 'com', 'bank', 'App.java'),
      'package com.bank;\nimport org.apache.commons.text.WordUtils;\npublic class App { public String fmt(String s) { return WordUtils.capitalize(s); } }\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(repoDir, 'src', 'test', 'java', 'com', 'bank', 'AppTest.java'),
      'package com.bank;\npublic class AppTest { void ok() {} }\n',
      'utf8'
    );

    let postBuildSawPatchedVersion = false;
    const workerRes = await defaultAppWorker({
      repoUrl: 'https://git.internal/bank/quarantined-app.git',
      appName: 'quarantined-app',
      applicationId: 'quarantined-app',
      repoDir,
      branch: 'main',
      rows: [
        {
          repoUrl: 'https://git.internal/bank/quarantined-app.git',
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
          fixedVersions: ['1.10.0', '1.12.0'],
          kev: true
        }
      },
      nexusVersionMap: {
        'org.apache.commons:commons-text': {
          availableVersions: ['1.10.0', '1.12.0'],
          quarantinedVersions: ['1.9']
        }
      },
      verifyBuild: true,
      applyQuickWins: true,
      emitTieredPrPackages: true,
      workspaceOutputRoot: wsRoot,
      compressTieredPackages: false,
      removeOriginalAfterCompress: false,
      baselineProbe: async () => ({
        passed: false,
        exitCode: 1,
        output:
          '[ERROR] Failed to transfer https://nexus.internal/repository/maven-public/org/apache/commons/commons-text/1.9/commons-text-1.9.jar: status code: 403, reason phrase: Forbidden - Quarantined by Sonatype Nexus Firewall'
      }),
      postBuildProbe: async () => {
        const pomNow = fs.readFileSync(path.join(repoDir, 'pom.xml'), 'utf8');
        postBuildSawPatchedVersion = pomNow.includes('<version>1.12.0</version>');
        return {
          passed: postBuildSawPatchedVersion,
          exitCode: postBuildSawPatchedVersion ? 0 : 1,
          testsExecuted: 3,
          output: postBuildSawPatchedVersion ? 'Tests run: 3, Failures: 0, Errors: 0' : 'Still quarantined'
        };
      }
    });

    assert.equal(postBuildSawPatchedVersion, true, 'Tier-1 patch 1.9 -> 1.12.0 MUST be applied even when baseline hit 403 quarantine');
    assert.equal(workerRes.buildStatus, 'BUILD_PASSED_AFTER_QUARANTINE_UNBLOCK');
    assert.equal(workerRes.buildVerified, true);

    const cve = workerRes.cves.find((c) => c.cveId === 'CVE-2022-42889');
    assert.ok(cve);
    assert.equal(cve.track, TRACKS.MINOR_OR_PATCH_UPGRADE);
    assert.equal(cve.targetVersion, '1.12.0');
    assert.equal(cve.cleared, true, 'Unblocked Tier-1 finding must be cleared');
    assert.equal(cve.prReady, true, 'Unblocked Tier-1 finding must be prReady');
    assert.equal(cve.baselineQuarantined, true);
    assert.equal(cve.baselineQuarantineUnblocked, true);
    assert.equal(cve.quarantined, false, 'Unblocked baseline quarantine MUST NOT stay flagged as quarantined=true');

    // Executive metrics classifier MUST NOT treat BUILD_PASSED_AFTER_QUARANTINE_UNBLOCK as pending or blocked!
    const eff = classifyFindingEffortAndBlocker(cve, workerRes);
    assert.equal(eff.effortTier, EFFORT_TIERS.EASY_AUTO_PR_VERIFIED);
    assert.equal(eff.blockerCategory, BLOCKER_CATEGORIES.NONE);
    assert.equal(eff.quarantined, false);
    assert.equal(eff.baselineQuarantineUnblocked, true);

    // Still-blocked quarantine case MUST remain classified as NEXUS_QUARANTINE_403
    const stillBlockedEff = classifyFindingEffortAndBlocker(
      {
        cveId: 'CVE-2026-5555',
        track: TRACKS.MINOR_OR_PATCH_UPGRADE,
        cleared: false,
        prReady: false,
        quarantined: true
      },
      { buildVerified: false, buildStatus: 'BUILD_BLOCKED_QUARANTINE' }
    );
    assert.equal(stillBlockedEff.effortTier, EFFORT_TIERS.EASY_QUICK_WIN_NEEDS_UNBLOCK);
    assert.equal(stillBlockedEff.blockerCategory, BLOCKER_CATEGORIES.NEXUS_QUARANTINE_403);
    assert.equal(stillBlockedEff.quarantined, true);

    // Portfolio aggregation & reports reflect UNBLOCKED (NOT pending!)
    const metrics = aggregatePortfolioResults([workerRes], { runId: 'run-q-unblock' });
    assert.equal(metrics.quarantinedTotal, 1);
    assert.equal(metrics.quarantinedUnblocked, 1);
    assert.equal(metrics.quarantinedStillBlocked, 0);

    const diag = explainBuildOutcomeConcise({
      tierName: 'TIER-1-QUICK-WINS',
      buildStatus: 'BUILD_PASSED_AFTER_QUARANTINE_UNBLOCK',
      passed: true
    });
    assert.match(diag.headline, /UNBLOCKED.*NOT pending/i);

    const humanMd = fs.readFileSync(workerRes.reviewReportPath, 'utf8');
    assert.match(humanMd, /UNBLOCKED/i);
    assert.equal(workerRes.tieredPrPackage.emitted, true);
    assert.deepEqual(workerRes.tieredPrPackage.materializedTiers, ['tier-1-quick-wins']);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('v18-3: Multi-internal-Nexus never treats a single source as whole picture across setup, triage, and polyglot module installation', () => {
  const tmp = makeTmpDir('foss-v18-multi-nexus-');
  const repoDir = path.join(tmp, 'polyglot-repo');
  const fakeHome = path.join(tmp, 'fake-home');
  const stateDir = path.join(repoDir, '.foss-remediator');

  try {
    fs.mkdirSync(path.join(repoDir, 'module-a'), { recursive: true });
    fs.mkdirSync(path.join(repoDir, '.cargo'), { recursive: true });
    fs.mkdirSync(path.join(fakeHome, '.m2'), { recursive: true });

    // 1. parseNexusUrls merges CLI --nexus-url WITH env NEXUS_URLS/NEXUS_URL (never drops secondary sources!)
    const mergedCliEnv = parseNexusUrls({
      nexusUrl: 'https://nexus-primary.internal/repository/maven-public',
      env: {
        NEXUS_URLS: 'https://nexus-secondary.internal/repository/maven-snapshots, https://artifactory-eu.internal/artifactory/libs-release',
        NEXUS_URL: 'https://nexus-backup.internal/repository/maven-group'
      }
    });
    assert.deepEqual(mergedCliEnv, [
      'https://nexus-primary.internal/repository/maven-public',
      'https://nexus-secondary.internal/repository/maven-snapshots',
      'https://artifactory-eu.internal/artifactory/libs-release',
      'https://nexus-backup.internal/repository/maven-group'
    ]);

    // 2. discoverInternalRegistryUrls aggregates ALL polyglot repo configs + submodules + host user configs (zero public hosts!)
    fs.writeFileSync(
      path.join(repoDir, 'pom.xml'),
      `<project><modules><module>module-a</module></modules>
        <repositories>
          <repository><id>central</id><url>https://repo1.maven.org/maven2</url></repository>
          <repository><id>corp-rel</id><url>https://nexus-rel.internal/repository/maven-releases</url></repository>
        </repositories>
      </project>`,
      'utf8'
    );
    fs.writeFileSync(
      path.join(repoDir, 'module-a', 'pom.xml'),
      `<project><repositories><repository><id>corp-snap</id><url>https://nexus-snap.internal/repository/maven-snapshots</url></repository></repositories></project>`,
      'utf8'
    );
    fs.writeFileSync(
      path.join(repoDir, 'build.gradle.kts'),
      `repositories { maven { url = uri("https://nexus-gradle.internal/repository/gradle-group") } mavenCentral() }\n`,
      'utf8'
    );
    fs.writeFileSync(
      path.join(repoDir, '.npmrc'),
      `registry=https://nexus-npm-main.internal/repository/npm-group/\n@corp:registry=https://nexus-npm-private.internal/repository/npm-internal/\n//nexus-npm-private.internal/:_authToken=SECRET_NEVER_EXPOSE\n`,
      'utf8'
    );
    fs.writeFileSync(
      path.join(repoDir, 'pyproject.toml'),
      `[[tool.uv.index]]\nurl = "https://nexus-pypi.internal/repository/pypi-group/simple"\n`,
      'utf8'
    );
    fs.writeFileSync(
      path.join(repoDir, 'NuGet.Config'),
      `<configuration><packageSources><add key="corp" value="https://nexus-nuget.internal/repository/nuget-group/index.json" /></packageSources></configuration>`,
      'utf8'
    );
    fs.writeFileSync(
      path.join(repoDir, '.cargo', 'config.toml'),
      `[registries.corp]\nindex = "sparse+https://nexus-cargo.internal/repository/cargo-index/"\n`,
      'utf8'
    );
    fs.writeFileSync(path.join(repoDir, 'Gemfile'), `source "https://nexus-ruby.internal/repository/rubygems-group"\n`, 'utf8');
    fs.writeFileSync(
      path.join(repoDir, 'composer.json'),
      JSON.stringify({ repositories: [{ type: 'composer', url: 'https://nexus-php.internal/repository/composer-group' }] }),
      'utf8'
    );
    const userM2Settings = path.join(fakeHome, '.m2', 'settings.xml');
    fs.writeFileSync(
      userM2Settings,
      `<settings><servers><server><id>corp-rel</id><username>svc</username></server></servers><profiles><profile><id>corp</id><repositories><repository><id>corp-rel</id><url>https://nexus-rel.internal/repository/maven-releases</url></repository></repositories></profile></profiles></settings>`,
      'utf8'
    );

    const allInternal = discoverInternalRegistryUrls({
      repoDir,
      nexusUrl: 'https://nexus-cli.internal/repository/maven-public',
      homeDir: fakeHome,
      env: {
        NEXUS_URLS: 'https://nexus-env.internal/repository/maven-extra',
        GOPROXY: 'https://nexus-go.internal/repository/go-group,https://proxy.golang.org,direct'
      }
    });
    for (const expected of [
      'https://nexus-cli.internal/repository/maven-public',
      'https://nexus-env.internal/repository/maven-extra',
      'https://nexus-go.internal/repository/go-group',
      'https://nexus-rel.internal/repository/maven-releases',
      'https://nexus-snap.internal/repository/maven-snapshots',
      'https://nexus-gradle.internal/repository/gradle-group',
      'https://nexus-npm-main.internal/repository/npm-group',
      'https://nexus-npm-private.internal/repository/npm-internal',
      'https://nexus-pypi.internal/repository/pypi-group/simple',
      'https://nexus-nuget.internal/repository/nuget-group/index.json',
      'https://nexus-cargo.internal/repository/cargo-index',
      'https://nexus-ruby.internal/repository/rubygems-group',
      'https://nexus-php.internal/repository/composer-group'
    ]) {
      assert.ok(allInternal.includes(expected), `Missing discovered internal Nexus source: ${expected}`);
    }
    assert.ok(!allInternal.some((u) => /repo1\.maven\.org|proxy\.golang\.org/.test(u)), 'Public hosts must be excluded');
    assert.ok(!allInternal.some((u) => /SECRET_NEVER_EXPOSE/.test(u)), 'GR-004: auth tokens must NEVER leak');

    // 3. resolveInternalToolchainSetup merges ALL 4 setup tiers (User + Repo Config + Confluence + Host Env)
    const setup = resolveInternalToolchainSetup({
      repoDir,
      ecosystem: 'java-maven',
      cliToolchain: { nexusUrls: ['https://nexus-cli.internal/repository/maven-public'] },
      sdlcContext: { confluenceNexusUrls: ['https://nexus-conf.internal/repository/maven-group'] },
      env: { NEXUS_URLS: 'https://nexus-env.internal/repository/maven-extra' }
    });
    assert.ok(setup.nexusUrls.includes('https://nexus-cli.internal/repository/maven-public'));
    assert.ok(setup.nexusUrls.includes('https://nexus-rel.internal/repository/maven-releases'));
    assert.ok(setup.nexusUrls.includes('https://nexus-snap.internal/repository/maven-snapshots'));
    assert.ok(setup.nexusUrls.includes('https://nexus-conf.internal/repository/maven-group'));
    assert.ok(setup.nexusUrls.includes('https://nexus-env.internal/repository/maven-extra'));
    assert.ok(setup.nexusSourcesByTier.repoConfig.includes('https://nexus-snap.internal/repository/maven-snapshots'));
    assert.ok(setup.nexusSourcesByTier.hostEnv.includes('https://nexus-env.internal/repository/maven-extra'));

    // 4. Multi-Nexus module installation overlays across Maven (merged user settings + snapshots), Gradle, Node (scoped), Python (uv unsafe-best-match)
    const mvnMergedOverlay = buildMultiNexusBuildOverlay({
      ecosystem: 'java-maven',
      repoDir,
      internalNexusUrls: [
        'https://nexus-rel.internal/repository/maven-releases',
        'https://nexus-snap.internal/repository/maven-snapshots'
      ],
      userMavenSettingsPath: userM2Settings,
      stateDir
    });
    assert.equal(mvnMergedOverlay.applied, true);
    assert.equal(mvnMergedOverlay.mergedUserSettings, true);
    assert.ok(mvnMergedOverlay.ephemeralConfigPath && fs.existsSync(mvnMergedOverlay.ephemeralConfigPath));
    const mergedXml = fs.readFileSync(mvnMergedOverlay.ephemeralConfigPath, 'utf8');
    assert.ok(mergedXml.includes('<id>corp-rel</id>'), 'Merged Maven settings must preserve existing Tier-1 <servers>');
    assert.ok(mergedXml.includes('https://nexus-snap.internal/repository/maven-snapshots'), 'Merged Maven settings must add missing internal Nexus source');
    assert.ok(mergedXml.includes('<snapshots><enabled>true</enabled>'), 'Internal snapshot Nexus source must enable snapshots');
    // Original user settings.xml MUST NOT be mutated!
    assert.ok(!fs.readFileSync(userM2Settings, 'utf8').includes('nexus-snap.internal'));

    const gradleOverlay = buildMultiNexusBuildOverlay({
      ecosystem: 'java-gradle',
      repoDir,
      internalNexusUrls: [
        'https://nexus-gradle-a.internal/repository/maven-public',
        'https://nexus-gradle-b.internal/repository/gradle-group'
      ],
      winningRegistryUrls: ['https://nexus-gradle-b.internal/repository/gradle-group'],
      stateDir
    });
    assert.equal(gradleOverlay.applied, true);
    assert.ok(gradleOverlay.extraGradleArgs.includes('--init-script'));
    assert.ok(gradleOverlay.ephemeralConfigPath && fs.existsSync(gradleOverlay.ephemeralConfigPath));
    const initGradle = fs.readFileSync(gradleOverlay.ephemeralConfigPath, 'utf8');
    assert.ok(initGradle.indexOf('nexus-gradle-b.internal') < initGradle.indexOf('nexus-gradle-a.internal'));

    const scopedNpm = extractScopedNpmRegistries({ repoDir });
    assert.equal(scopedNpm['@corp'], 'https://nexus-npm-private.internal/repository/npm-internal');
    const nodeOverlay = buildMultiNexusBuildOverlay({
      ecosystem: 'node-npm',
      repoDir,
      internalNexusUrls: [
        'https://nexus-npm-main.internal/repository/npm-group',
        'https://nexus-npm-private.internal/repository/npm-internal'
      ],
      stateDir
    });
    assert.equal(nodeOverlay.applied, true);
    assert.ok(nodeOverlay.ephemeralConfigPath && fs.existsSync(nodeOverlay.ephemeralConfigPath));
    assert.equal(nodeOverlay.extraEnv.NPM_CONFIG_USERCONFIG, nodeOverlay.ephemeralConfigPath);
    const npmrcOverlayText = fs.readFileSync(nodeOverlay.ephemeralConfigPath, 'utf8');
    assert.ok(npmrcOverlayText.includes('registry=https://nexus-npm-main.internal/repository/npm-group'));
    assert.ok(npmrcOverlayText.includes('@corp:registry=https://nexus-npm-private.internal/repository/npm-internal'));
    assert.ok(!npmrcOverlayText.includes('SECRET_NEVER_EXPOSE'), 'GR-004: ephemeral npmrc must NEVER copy auth tokens');

    const pyOverlay = buildMultiNexusBuildOverlay({
      ecosystem: 'python-pip',
      internalNexusUrls: [
        'https://pypi-a.internal/simple',
        'https://pypi-b.internal/simple'
      ]
    });
    assert.equal(pyOverlay.extraEnv.PIP_INDEX_URL, 'https://pypi-a.internal/simple');
    assert.equal(pyOverlay.extraEnv.PIP_EXTRA_INDEX_URL, 'https://pypi-b.internal/simple');
    assert.equal(pyOverlay.extraEnv.UV_INDEX_STRATEGY, 'unsafe-best-match');
    assert.ok(pyOverlay.extraEnv.PIP_TRUSTED_HOST.includes('pypi-a.internal'));
    assert.ok(pyOverlay.extraEnv.PIP_TRUSTED_HOST.includes('pypi-b.internal'));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('v18-4: Architecture principles (docs/ARCHITECTURE.md) and AGENTS.md sync cleanly with strict GFM validity', () => {
  const archMd = fs.readFileSync(path.resolve('docs/ARCHITECTURE.md'), 'utf8');
  const agentsMd = fs.readFileSync(path.resolve('AGENTS.md'), 'utf8');

  assert.equal(validateMarkdownFormat(archMd).valid, true, 'docs/ARCHITECTURE.md must pass GFM lint');
  assert.equal(validateMarkdownFormat(agentsMd).valid, true, 'AGENTS.md must pass GFM lint');

  assert.match(archMd, /ONLY create `\/workspace\/\{repoSlug\}` PR packages.*TRUE patch/i);
  assert.match(archMd, /Baseline Nexus 403 Quarantine Is NOT Pending/i);
  assert.match(archMd, /NEVER treating a single internal Nexus source as the whole picture/i);
  assert.match(archMd, /UV_INDEX_STRATEGY=unsafe-best-match/);
  assert.match(archMd, /NO_EMPTY_TIER_NOISE/);

  assert.match(agentsMd, /ONLY create `\/workspace\/\{repoSlug\}` PR packages.*true patch/i);
  assert.match(agentsMd, /NEVER treat a baseline Nexus 403 quarantine block as pending/i);
  assert.match(agentsMd, /NEVER treat a single internal Nexus source as the whole picture/i);
});
