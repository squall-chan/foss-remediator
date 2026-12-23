import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import {
  buildLanguageIqScanPlan,
  createIqDiscoveryCoordinator,
  extractAllCvesFromIqReport
} from '../lib/sonatype-iq-scanner.mjs';
import { extractCveDetailsFromIqReport } from '../lib/sonatype-iq.mjs';
import { queryNexusAvailableVersions, reconcileFixWithNexus } from '../lib/nexus-registry.mjs';
import { defaultAppWorker } from '../lib/portfolio-orchestrator.mjs';
import { classifyRemediationTier } from '../lib/excel-exporter.mjs';
import { TRACKS } from '../lib/state-machine.mjs';

function makeTmpDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function writeMavenDemoRepo(dir, { pomXml, javaSource }) {
  fs.mkdirSync(path.join(dir, 'src/main/java/com/demo'), { recursive: true });
  fs.writeFileSync(path.join(dir, 'pom.xml'), pomXml, 'utf8');
  fs.writeFileSync(path.join(dir, 'src/main/java/com/demo/App.java'), javaSource, 'utf8');
}

test('iq-fix-1: IQ REST API failure (HTTP 403 / timeout / network error) never blocks fallback to live clm-maven-plugin:evaluate', async () => {
  const repoDir = makeTmpDir('iq-clm-fallback-');
  try {
    writeMavenDemoRepo(repoDir, {
      pomXml: `<project><modelVersion>4.0.0</modelVersion><groupId>com.demo</groupId><artifactId>svc-a</artifactId><version>1.0.0</version>
        <dependencies><dependency><groupId>com.fasterxml.jackson.core</groupId><artifactId>jackson-databind</artifactId><version>2.15.2</version></dependency></dependencies></project>`,
      javaSource: `package com.demo; import com.fasterxml.jackson.databind.ObjectMapper; public class App { ObjectMapper m = new ObjectMapper(); }`
    });

    // Verify Maven scan plan explicitly targets com.sonatype.clm:clm-maven-plugin:evaluate
    const scanPlan = buildLanguageIqScanPlan({
      repoDir,
      ecosystem: 'java-maven',
      applicationId: 'svc-a',
      iqServerUrl: 'https://iq.internal:8070'
    });
    assert.equal(scanPlan.primary.tool, 'clm-maven-plugin');
    assert.ok(scanPlan.primary.args.includes('com.sonatype.clm:clm-maven-plugin:evaluate'));

    // Scenario A: REST API returns 403 Forbidden -> must fall back to clm-maven-plugin executor
    const coordinator = createIqDiscoveryCoordinator({ maxIqConcurrency: 4 });
    let clmCalls = 0;
    const failing403Fetch = async () => ({
      ok: false,
      status: 403,
      headers: new Map(),
      text: async () => 'Forbidden'
    });

    const clmExecutor = async ({ applicationId, restFallbackReason }) => {
      clmCalls += 1;
      assert.ok(restFallbackReason, 'restFallbackReason must explain why REST fell back to CLM build');
      return {
        reportId: `clm-build-rep-${clmCalls}`,
        reportUrl: `https://iq.internal:8070/ui/links/application/${applicationId}/report/clm-build-rep-${clmCalls}`,
        reportData: {
          components: [
            {
              packageUrl: 'pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.15.2',
              componentIdentifier: {
                format: 'maven',
                coordinates: { groupId: 'com.fasterxml.jackson.core', artifactId: 'jackson-databind', version: '2.15.2' }
              },
              securityData: {
                securityIssues: [{ reference: 'CVE-2023-35116', severity: 7.5 }]
              },
              remediation: {
                versionChanges: [
                  {
                    type: 'next-non-failing',
                    data: { component: { componentIdentifier: { coordinates: { version: '2.15.4' } } } }
                  }
                ]
              }
            }
          ]
        }
      };
    };

    const resA = await coordinator.discoverForApplication({
      repoDir,
      repoUrl: 'https://git.internal/svc-a.git',
      ecosystem: 'java-maven',
      applicationId: 'svc-a',
      appName: 'svc-a',
      iqServerUrl: 'https://iq.internal:8070',
      mode: 'discovery',
      iqFetchImpl: failing403Fetch,
      iqScanExecutor: clmExecutor
    });

    assert.equal(clmCalls, 1);
    assert.equal(resA.discoverySource, 'SONATYPE_IQ_BUILD_FALLBACK');
    assert.equal(resA.discoveredRows.length, 1);
    assert.deepEqual(resA.discoveredRows[0].fixedVersions, ['2.15.4']);
    assert.equal(resA.discoveredRows[0].iqDetail?.recommendedVersions?.nextNonFailing, '2.15.4');

    // Scenario B: Hard network failure (ECONNREFUSED) on REST trips restCircuitBreaker,
    // yet build-plugin circuit breaker (`unreachableOrigins`) MUST remain CLOSED so CLM fallback still runs!
    const networkFailFetch = async () => {
      const err = new Error('connect ECONNREFUSED 10.0.0.5:8070');
      err.code = 'ECONNREFUSED';
      throw err;
    };

    const resB1 = await coordinator.discoverForApplication({
      repoDir,
      repoUrl: 'https://git.internal/svc-b1.git',
      ecosystem: 'java-maven',
      applicationId: 'svc-b1',
      appName: 'svc-b1',
      iqServerUrl: 'https://iq.internal:8070',
      mode: 'discovery',
      iqFetchImpl: networkFailFetch,
      iqScanExecutor: clmExecutor
    });
    const resB2 = await coordinator.discoverForApplication({
      repoDir,
      repoUrl: 'https://git.internal/svc-b2.git',
      ecosystem: 'java-maven',
      applicationId: 'svc-b2',
      appName: 'svc-b2',
      iqServerUrl: 'https://iq.internal:8070',
      mode: 'discovery',
      iqFetchImpl: networkFailFetch,
      iqScanExecutor: clmExecutor
    });

    assert.equal(clmCalls, 3, 'Every REST failure must still fall back cleanly to clm-maven-plugin');
    assert.equal(resB1.discoverySource, 'SONATYPE_IQ_BUILD_FALLBACK');
    assert.equal(resB2.discoverySource, 'SONATYPE_IQ_BUILD_FALLBACK');
    assert.equal(
      coordinator.unreachableOrigins.canAttempt('https://iq.internal:8070', { reserveProbe: false }).allowed,
      true,
      'REST circuit breaker must NEVER poison build-plugin unreachableOrigins'
    );
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
  }
});

test('iq-fix-2: All Sonatype IQ minor-fix JSON shapes (next-non-failing, suggestedVersionChanges, purl-only, vulnerableVersionRange) surface in Tier 1 Quick Wins report', async () => {
  const repoDir = makeTmpDir('iq-shapes-repo-');
  const workspaceOut = makeTmpDir('iq-shapes-ws-');
  try {
    writeMavenDemoRepo(repoDir, {
      pomXml: `<project><modelVersion>4.0.0</modelVersion><groupId>com.demo</groupId><artifactId>iq-shapes-app</artifactId><version>1.0.0</version>
        <dependencies>
          <dependency><groupId>com.fasterxml.jackson.core</groupId><artifactId>jackson-databind</artifactId><version>2.15.2</version></dependency>
          <dependency><groupId>commons-io</groupId><artifactId>commons-io</artifactId><version>2.11.0</version></dependency>
          <dependency><groupId>org.apache.commons</groupId><artifactId>commons-text</artifactId><version>1.9</version></dependency>
          <dependency><groupId>io.netty</groupId><artifactId>netty-handler</artifactId><version>4.1.100.Final</version></dependency>
        </dependencies></project>`,
      javaSource: `package com.demo;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.apache.commons.io.FileUtils;
import org.apache.commons.text.StringSubstitutor;
import io.netty.handler.codec.http.HttpServerCodec;
public class App {
  void run(String s) {
    new ObjectMapper();
    FileUtils.getTempDirectory();
    StringSubstitutor.createInterpolator().replace(s);
    new HttpServerCodec();
  }
}`
    });

    const iqReport = {
      reportHtmlUrl: 'https://iq.internal:8070/ui/links/application/iq-shapes-app/report/r-shapes',
      components: [
        // Shape 1: next-non-failing (minor 2.15.4) + next-no-violations (major 3.0.0) -> must pick 2.15.4 Tier 1!
        {
          packageUrl: 'pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.15.2',
          componentIdentifier: {
            format: 'maven',
            coordinates: { groupId: 'com.fasterxml.jackson.core', artifactId: 'jackson-databind', version: '2.15.2' }
          },
          securityData: { securityIssues: [{ reference: 'CVE-2023-35116', severity: 7.5 }] },
          remediation: {
            versionChanges: [
              { type: 'next-non-failing', data: { component: { componentIdentifier: { coordinates: { version: '2.15.4' } } } } },
              { type: 'next-no-violations', data: { component: { componentIdentifier: { coordinates: { version: '3.0.0' } } } } }
            ]
          }
        },
        // Shape 2: suggestedVersionChanges with packageUrl-only version target
        {
          packageUrl: 'pkg:maven/commons-io/commons-io@2.11.0',
          componentIdentifier: {
            format: 'maven',
            coordinates: { groupId: 'commons-io', artifactId: 'commons-io', version: '2.11.0' }
          },
          securityData: { securityIssues: [{ reference: 'CVE-2024-47554', severity: 6.5 }] },
          remediation: {
            remediation: {
              suggestedVersionChanges: [
                { type: 'next-no-violations', data: { component: { packageUrl: 'pkg:maven/commons-io/commons-io@2.16.1' } } }
              ]
            }
          }
        },
        // Shape 3: packageUrl-only component (no coordinates!) + vulnerableVersionRange "[1.0,1.10.0)"
        {
          packageUrl: 'pkg:maven/org.apache.commons/commons-text@1.9',
          securityData: {
            securityIssues: [{ reference: 'CVE-2022-42889', severity: 9.8, vulnerableVersionRange: '[1.5,1.10.0)' }]
          }
        },
        // Shape 4: Sonatype reference with cve alias + fixedVersion on issue
        {
          packageUrl: 'pkg:maven/io.netty/netty-handler@4.1.100.Final',
          componentIdentifier: {
            format: 'maven',
            coordinates: { groupId: 'io.netty', artifactId: 'netty-handler', version: '4.1.100.Final' }
          },
          securityData: {
            securityIssues: [
              { reference: 'sonatype-2024-9999', cve: 'CVE-2024-29025', severity: 7.5, fixedVersion: '4.1.115.Final' }
            ]
          }
        }
      ]
    };

    const rows = extractAllCvesFromIqReport(iqReport, {
      repoUrl: 'https://git.internal/iq-shapes-app.git',
      applicationId: 'iq-shapes-app',
      appName: 'iq-shapes-app'
    });

    assert.equal(rows.length, 4);
    assert.equal(rows.find((r) => r.cveId === 'CVE-2022-42889')?.installedVersion, '1.9');
    assert.ok(rows.find((r) => r.cveId === 'CVE-2022-42889')?.fixedVersions.includes('1.10.0'));
    assert.ok(rows.find((r) => r.cveId === 'CVE-2024-47554')?.iqDetail?.recommendedVersions?.allCandidates?.includes('2.16.1'));
    assert.ok(rows.find((r) => r.cveId === 'CVE-2024-29025')?.fixedVersions.includes('4.1.115.Final'));

    const res = await defaultAppWorker({
      repoUrl: 'https://git.internal/iq-shapes-app.git',
      appName: 'iq-shapes-app',
      repoDir,
      branch: 'main',
      rows,
      offline: true,
      referenceDate: '2026-12-23',
      verifyBuild: true,
      baselineProbe: async () => ({ passed: true, exitCode: 0, output: 'OK' }),
      postBuildProbe: async () => ({ passed: true, exitCode: 0, output: 'OK' }),
      emitTieredPrPackages: true,
      workspaceOutputRoot: workspaceOut,
      compressTieredPackages: false,
      removeOriginalAfterCompress: false
    });

    assert.equal(res.cves.length, 4);
    for (const c of res.cves) {
      assert.equal(c.track, TRACKS.MINOR_OR_PATCH_UPGRADE, `${c.cveId} (${c.packageKey}) must route to MINOR_OR_PATCH_UPGRADE, got ${c.track}`);
    }
    assert.equal(res.cves.find((c) => c.cveId === 'CVE-2023-35116')?.targetVersion, '2.15.4');
    assert.equal(res.cves.find((c) => c.cveId === 'CVE-2024-47554')?.targetVersion, '2.16.1');
    assert.equal(res.cves.find((c) => c.cveId === 'CVE-2022-42889')?.targetVersion, '1.10.0');
    assert.equal(res.cves.find((c) => c.cveId === 'CVE-2024-29025')?.targetVersion, '4.1.115.Final');

    assert.equal(res.tieredPrPackage?.error, undefined, `tieredPrPackage failed: ${res.tieredPrPackage?.error}`);
    const tier1ReportPath = path.join(res.tieredPrPackage.workspaceOutputDir, 'tier-1-quick-wins', 'TIER_1_QUICK_WINS_REPORT.md');
    assert.ok(fs.existsSync(tier1ReportPath), 'TIER_1_QUICK_WINS_REPORT.md must exist');
    const tier1Md = fs.readFileSync(tier1ReportPath, 'utf8');
    assert.match(tier1Md, /CVE-2023-35116/);
    assert.match(tier1Md, /2\.15\.2 -> 2\.15\.4/);
    assert.match(tier1Md, /CVE-2024-47554/);
    assert.match(tier1Md, /2\.11\.0 -> 2\.16\.1/);
    assert.match(tier1Md, /CVE-2022-42889/);
    assert.match(tier1Md, /1\.9 -> 1\.10\.0/);
    assert.match(tier1Md, /CVE-2024-29025/);
    assert.match(tier1Md, /4\.1\.100\.Final -> 4\.1\.115\.Final/);
    assert.equal(res.tieredPrPackage.tiers.tier1.findingCount, 4);
    assert.equal(res.tieredPrPackage.tiers.tier2.findingCount, 0);
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
    fs.rmSync(workspaceOut, { recursive: true, force: true });
  }
});

test('iq-fix-3: Parent-managed Maven dep (installedVersion=managed) backfills concrete version from effectiveParentModel and lands in Tier 1 (not Tier 2 Major!)', async () => {
  const repoDir = makeTmpDir('iq-managed-repo-');
  const workspaceOut = makeTmpDir('iq-managed-ws-');
  try {
    writeMavenDemoRepo(repoDir, {
      pomXml: `<project>
  <modelVersion>4.0.0</modelVersion>
  <parent>
    <groupId>com.corp.platform</groupId>
    <artifactId>corp-spring-parent</artifactId>
    <version>1.4.0</version>
  </parent>
  <groupId>com.corp.payments</groupId>
  <artifactId>managed-child-svc</artifactId>
  <version>1.0.0</version>
  <dependencies>
    <dependency>
      <groupId>com.fasterxml.jackson.core</groupId>
      <artifactId>jackson-databind</artifactId>
    </dependency>
  </dependencies>
</project>`,
      javaSource: `package com.demo; import com.fasterxml.jackson.databind.ObjectMapper; public class App { ObjectMapper om = new ObjectMapper(); }`
    });

    const parentPomXml = `<project>
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.corp.platform</groupId>
  <artifactId>corp-spring-parent</artifactId>
  <version>1.4.0</version>
  <properties>
    <java.version>17</java.version>
    <jackson.version>2.15.2</jackson.version>
  </properties>
  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>com.fasterxml.jackson.core</groupId>
        <artifactId>jackson-databind</artifactId>
        <version>\${jackson.version}</version>
      </dependency>
    </dependencies>
  </dependencyManagement>
</project>`;

    const res = await defaultAppWorker({
      repoUrl: 'https://git.internal/managed-child-svc.git',
      appName: 'managed-child-svc',
      repoDir,
      branch: 'main',
      rows: [
        {
          repoUrl: 'https://git.internal/managed-child-svc.git',
          cveId: 'CVE-2023-35116',
          packageKey: 'com.fasterxml.jackson.core:jackson-databind',
          installedVersion: 'managed',
          fixedVersions: ['2.15.4'],
          triageSource: 'INTERNAL_SONATYPE_IQ',
          severity: 'HIGH'
        }
      ],
      pomMap: { 'com.corp.platform:corp-spring-parent@1.4.0': parentPomXml },
      offline: true,
      referenceDate: '2026-12-23',
      verifyBuild: true,
      baselineProbe: async () => ({ passed: true, exitCode: 0, output: 'OK' }),
      postBuildProbe: async () => ({ passed: true, exitCode: 0, output: 'OK' }),
      emitTieredPrPackages: true,
      workspaceOutputRoot: workspaceOut,
      compressTieredPackages: false,
      removeOriginalAfterCompress: false
    });

    assert.equal(res.cves.length, 1);
    const cve = res.cves[0];
    assert.equal(cve.installedVersion, '2.15.2', 'managed version must backfill from effectiveParentModel BEFORE track routing');
    assert.equal(cve.track, TRACKS.MINOR_OR_PATCH_UPGRADE, 'Same-major 2.15.2 -> 2.15.4 must NOT misroute to Tier 2 Major');
    assert.equal(cve.targetVersion, '2.15.4');
    assert.equal(res.tieredPrPackage?.error, undefined, `tieredPrPackage failed: ${res.tieredPrPackage?.error}`);
    assert.equal(res.tieredPrPackage.tiers.tier1.findingCount, 1);
    assert.equal(res.tieredPrPackage.tiers.tier2.findingCount, 0);
    const tier1ReportPath = path.join(res.tieredPrPackage.workspaceOutputDir, 'tier-1-quick-wins', 'TIER_1_QUICK_WINS_REPORT.md');
    const tier1Md = fs.readFileSync(tier1ReportPath, 'utf8');
    assert.match(tier1Md, /2\.15\.2 -> 2\.15\.4/);
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
    fs.rmSync(workspaceOut, { recursive: true, force: true });
  }
});

test('iq-fix-4: IQ major-only next-no-violations still discovers same-major minor fix; empty Nexus REST falls back to maven-metadata.xml and never wipes IQ minor fixes; qualifier matching works', async () => {
  // Part A: Empty Nexus REST `{ items: [] }` falls through to maven-metadata.xml
  const nexusUrlsCalled = [];
  const nexusInfo = await queryNexusAvailableVersions({
    ecosystem: 'java-maven',
    packageKey: 'com.fasterxml.jackson.core:jackson-databind',
    nexusUrl: 'https://nexus.internal/repository/maven-public',
    fetchImpl: async (url) => {
      nexusUrlsCalled.push(String(url));
      if (String(url).includes('/service/rest/v1/search')) {
        return { ok: true, status: 200, text: async () => JSON.stringify({ items: [] }) };
      }
      if (String(url).endsWith('maven-metadata.xml')) {
        return {
          ok: true,
          status: 200,
          text: async () =>
            '<metadata><versioning><versions><version>2.15.2</version><version>2.15.4</version></versions></versioning></metadata>'
        };
      }
      return { ok: false, status: 404, text: async () => 'Not found' };
    }
  });
  assert.equal(nexusInfo.queried, true);
  assert.equal(nexusInfo.source, 'maven-metadata-xml');
  assert.ok(nexusInfo.availableVersions.includes('2.15.4'));
  assert.ok(nexusUrlsCalled.some((u) => u.includes('/service/rest/v1/search')));
  assert.ok(nexusUrlsCalled.some((u) => u.endsWith('maven-metadata.xml')));

  // Part B: Empty unindexed Nexus response NEVER wipes verified IQ minor fixes
  const recEmptyNexus = reconcileFixWithNexus({
    packageKey: 'com.fasterxml.jackson.core:jackson-databind',
    installedVersion: '2.15.2',
    reliableFixedVersions: ['2.15.4'],
    nexusInfo: { queried: true, availableVersions: [], quarantinedVersions: [] },
    referenceDate: '2026-12-23'
  });
  assert.equal(recEmptyNexus.selectedVersion, '2.15.4');
  assert.equal(recEmptyNexus.upgradeKind, 'SAME_MAJOR');

  // Part C: Qualifier-aware matching (4.1.115 <-> 4.1.115.Final)
  const recQualifier = reconcileFixWithNexus({
    packageKey: 'io.netty:netty-handler',
    installedVersion: '4.1.100.Final',
    reliableFixedVersions: ['4.1.115'],
    nexusInfo: { queried: true, availableVersions: ['4.1.100.Final', '4.1.115.Final'], quarantinedVersions: [] },
    referenceDate: '2026-12-23'
  });
  assert.equal(recQualifier.selectedVersion, '4.1.115.Final');
  assert.equal(recQualifier.upgradeKind, 'SAME_MAJOR');

  // Part D: IQ returns ONLY Major `next-no-violations` (6.1.15 on 5.3.31) -> orchestrator STILL checks fallback advisory
  // and recovers the same-major Tier 1 minor fix (5.3.39), while empty Nexus never wipes it!
  const repoDir = makeTmpDir('iq-major-fallback-');
  const workspaceOut = makeTmpDir('iq-major-ws-');
  try {
    writeMavenDemoRepo(repoDir, {
      pomXml: `<project><modelVersion>4.0.0</modelVersion><groupId>com.demo</groupId><artifactId>spring-svc</artifactId><version>1.0.0</version>
        <dependencies><dependency><groupId>org.springframework</groupId><artifactId>spring-webmvc</artifactId><version>5.3.31</version></dependency></dependencies></project>`,
      javaSource: `package com.demo; import org.springframework.web.servlet.DispatcherServlet; public class App { DispatcherServlet ds; }`
    });

    const res = await defaultAppWorker({
      repoUrl: 'https://git.internal/spring-svc.git',
      appName: 'spring-svc',
      repoDir,
      branch: 'main',
      rows: [
        {
          repoUrl: 'https://git.internal/spring-svc.git',
          cveId: 'CVE-2024-38819',
          packageKey: 'org.springframework:spring-webmvc',
          installedVersion: '5.3.31',
          fixedVersions: ['6.1.15'],
          triageSource: 'INTERNAL_SONATYPE_IQ',
          severity: 'HIGH',
          iqDetail: { recommendedVersions: { nextNoViolations: '6.1.15', allCandidates: ['6.1.15'] } }
        }
      ],
      advisoryMap: {
        'CVE-2024-38819': {
          packageKey: 'org.springframework:spring-webmvc',
          fixedVersions: ['5.3.39', '6.1.15'],
          severity: 'HIGH'
        }
      },
      nexusVersionMap: {
        // Empty Nexus entry must NOT wipe verified minor fix!
        'org.springframework:spring-webmvc': { availableVersions: [], quarantinedVersions: [] }
      },
      offline: false,
      allowLiveAdvisory: false,
      referenceDate: '2026-12-23',
      verifyBuild: true,
      baselineProbe: async () => ({ passed: true, exitCode: 0, output: 'OK' }),
      postBuildProbe: async () => ({ passed: true, exitCode: 0, output: 'OK' }),
      emitTieredPrPackages: true,
      workspaceOutputRoot: workspaceOut,
      compressTieredPackages: false,
      removeOriginalAfterCompress: false
    });

    assert.equal(res.cves.length, 1);
    assert.equal(res.cves[0].track, TRACKS.MINOR_OR_PATCH_UPGRADE);
    assert.equal(res.cves[0].targetVersion, '5.3.39');
    assert.equal(res.tieredPrPackage?.error, undefined, `tieredPrPackage failed: ${res.tieredPrPackage?.error}`);
    assert.equal(res.tieredPrPackage.tiers.tier1.findingCount, 1);
    assert.equal(res.tieredPrPackage.tiers.tier2.findingCount, 0);
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
    fs.rmSync(workspaceOut, { recursive: true, force: true });
  }
});

test('iq-fix-5: Shared CVE ID across 2 components never overwrites IQ minor fixes, and classifyRemediationTier routes subsumed & minor aliases to Tier 1', async () => {
  const sharedIqJson = {
    components: [
      {
        packageUrl: 'pkg:maven/com.fasterxml.jackson.core/jackson-core@2.15.2',
        componentIdentifier: {
          format: 'maven',
          coordinates: { groupId: 'com.fasterxml.jackson.core', artifactId: 'jackson-core', version: '2.15.2' }
        },
        securityData: { securityIssues: [{ reference: 'CVE-2023-35116', severity: 7.5 }] },
        remediation: {
          versionChanges: [{ type: 'next-non-failing', data: { component: { packageUrl: 'pkg:maven/com.fasterxml.jackson.core/jackson-core@2.15.4' } } }]
        }
      },
      {
        packageUrl: 'pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.15.1',
        componentIdentifier: {
          format: 'maven',
          coordinates: { groupId: 'com.fasterxml.jackson.core', artifactId: 'jackson-databind', version: '2.15.1' }
        },
        securityData: { securityIssues: [{ reference: 'CVE-2023-35116', severity: 7.5 }] },
        remediation: {
          versionChanges: [{ type: 'next-non-failing', data: { component: { packageUrl: 'pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.15.5' } } }]
        }
      }
    ]
  };

  // Verify extractCveDetailsFromIqReport distinguishes both components sharing CVE-2023-35116
  const dCore = extractCveDetailsFromIqReport(sharedIqJson, {
    cveId: 'CVE-2023-35116',
    packageKey: 'com.fasterxml.jackson.core:jackson-core'
  });
  const dBind = extractCveDetailsFromIqReport(sharedIqJson, {
    cveId: 'CVE-2023-35116',
    packageKey: 'com.fasterxml.jackson.core:jackson-databind'
  });
  assert.equal(dCore.installedVersion, '2.15.2');
  assert.equal(dCore.recommendedVersions?.nextNonFailing, '2.15.4');
  assert.equal(dBind.installedVersion, '2.15.1');
  assert.equal(dBind.recommendedVersions?.nextNonFailing, '2.15.5');

  // Verify classifyRemediationTier handles SUBSUMED_BY_PARENT_UPGRADE, minor aliases, and trackless same-major
  assert.equal(classifyRemediationTier({ track: 'SUBSUMED_BY_PARENT_UPGRADE' }).tierNumber, 1);
  assert.equal(classifyRemediationTier({ track: 'MINOR_UPGRADE' }).tierNumber, 1);
  assert.equal(classifyRemediationTier({ track: 'PATCH_UPGRADE' }).tierNumber, 1);
  assert.equal(classifyRemediationTier({ track: 'QUICK_WIN' }).tierNumber, 1);
  assert.equal(classifyRemediationTier({ bomContext: { subsumedByParent: { packageKey: 'org.springframework.boot:spring-boot-starter-parent' } } }).tierNumber, 1);
  assert.equal(classifyRemediationTier({ installedVersion: '2.15.2', targetVersion: '2.15.4' }).tierNumber, 1);
  assert.equal(classifyRemediationTier({ track: TRACKS.MAJOR_UPGRADE_DEEP_DIVE }).tierNumber, 2);
  assert.equal(classifyRemediationTier({ track: TRACKS.NO_FIX_REMEDIATION_PLAN }).tierNumber, 3);

  // End-to-end check: both components with identical CVE-2023-35116 keep their own targetVersions in Tier 1!
  const repoDir = makeTmpDir('iq-shared-cve-');
  const workspaceOut = makeTmpDir('iq-shared-ws-');
  try {
    writeMavenDemoRepo(repoDir, {
      pomXml: `<project><modelVersion>4.0.0</modelVersion><groupId>com.demo</groupId><artifactId>shared-cve-app</artifactId><version>1.0.0</version>
        <dependencies>
          <dependency><groupId>com.fasterxml.jackson.core</groupId><artifactId>jackson-core</artifactId><version>2.15.2</version></dependency>
          <dependency><groupId>com.fasterxml.jackson.core</groupId><artifactId>jackson-databind</artifactId><version>2.15.1</version></dependency>
        </dependencies></project>`,
      javaSource: `package com.demo; import com.fasterxml.jackson.core.JsonFactory; import com.fasterxml.jackson.databind.ObjectMapper; public class App { JsonFactory jf = new JsonFactory(); ObjectMapper om = new ObjectMapper(); }`
    });

    const rows = extractAllCvesFromIqReport(sharedIqJson, {
      repoUrl: 'https://git.internal/shared-cve-app.git',
      applicationId: 'shared-cve-app',
      appName: 'shared-cve-app'
    });
    assert.equal(rows.length, 2);

    const res = await defaultAppWorker({
      repoUrl: 'https://git.internal/shared-cve-app.git',
      appName: 'shared-cve-app',
      repoDir,
      branch: 'main',
      rows,
      offline: true,
      referenceDate: '2026-12-23',
      verifyBuild: true,
      baselineProbe: async () => ({ passed: true, exitCode: 0, output: 'OK' }),
      postBuildProbe: async () => ({ passed: true, exitCode: 0, output: 'OK' }),
      emitTieredPrPackages: true,
      workspaceOutputRoot: workspaceOut,
      compressTieredPackages: false,
      removeOriginalAfterCompress: false
    });

    const byPkg = new Map(res.cves.map((c) => [c.packageKey, c]));
    assert.equal(byPkg.get('com.fasterxml.jackson.core:jackson-core')?.targetVersion, '2.15.4');
    assert.equal(byPkg.get('com.fasterxml.jackson.core:jackson-databind')?.targetVersion, '2.15.5');
    assert.equal(res.tieredPrPackage?.error, undefined, `tieredPrPackage failed: ${res.tieredPrPackage?.error}`);
    assert.equal(res.tieredPrPackage.tiers.tier1.findingCount, 2);
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
    fs.rmSync(workspaceOut, { recursive: true, force: true });
  }
});
