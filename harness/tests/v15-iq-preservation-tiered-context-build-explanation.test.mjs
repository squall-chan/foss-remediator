import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { explainBuildOutcomeConcise } from '../lib/build-failure-explainer.mjs';
import { extractAllCvesFromIqReport } from '../lib/sonatype-iq-scanner.mjs';
import { defaultAppWorker } from '../lib/portfolio-orchestrator.mjs';
import { validateRepoBundleAccuracy } from '../lib/tiered-pr-packager.mjs';

function makeTmpDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function createSampleMavenRepoWith3Tiers(prefix) {
  const repoDir = makeTmpDir(prefix);
  fs.mkdirSync(path.join(repoDir, 'src', 'main', 'java', 'com', 'bank'), { recursive: true });
  fs.mkdirSync(path.join(repoDir, 'src', 'test', 'java', 'com', 'bank'), { recursive: true });
  fs.writeFileSync(
    path.join(repoDir, 'pom.xml'),
    `<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.bank</groupId>
  <artifactId>payments-gateway</artifactId>
  <version>1.0.0</version>
  <dependencies>
    <dependency>
      <groupId>com.fasterxml.jackson.core</groupId>
      <artifactId>jackson-databind</artifactId>
      <version>2.14.0</version>
    </dependency>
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
  </dependencies>
</project>
`,
    'utf8'
  );
  fs.writeFileSync(
    path.join(repoDir, 'src', 'main', 'java', 'com', 'bank', 'ConfigLoader.java'),
    `package com.bank;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.Constructor;
import org.apache.commons.httpclient.HttpClient;
public class ConfigLoader {
  private final ObjectMapper mapper = new ObjectMapper();
  public Object parseYaml(String raw) {
    Yaml yaml = new Yaml(new Constructor(Object.class));
    return yaml.load(raw);
  }
  public HttpClient client() {
    return new HttpClient();
  }
}
`,
    'utf8'
  );
  fs.writeFileSync(
    path.join(repoDir, 'src', 'test', 'java', 'com', 'bank', 'ConfigLoaderTest.java'),
    'package com.bank; public class ConfigLoaderTest { void ok() {} }\n',
    'utf8'
  );
  return repoDir;
}

function createSampleSonatypeIqReportJson() {
  return {
    reportHtmlUrl: 'https://iq.internal.bank/ui/links/application/payments-gateway/report/rep-9001',
    policyData: {
      policyAlerts: [
        {
          policyName: 'Security-Critical',
          threatLevel: 10,
          policyAction: 'fail',
          componentFacts: [
            {
              componentIdentifier: {
                format: 'maven',
                coordinates: { groupId: 'org.yaml', artifactId: 'snakeyaml', version: '1.33' }
              }
            }
          ]
        }
      ]
    },
    components: [
      {
        packageUrl: 'pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.14.0',
        componentIdentifier: {
          format: 'maven',
          coordinates: { groupId: 'com.fasterxml.jackson.core', artifactId: 'jackson-databind', version: '2.14.0' }
        },
        dependencyData: {
          directDependency: true,
          parentComponentPurls: []
        },
        pathnames: ['WEB-INF/lib/jackson-databind-2.14.0.jar'],
        securityData: {
          securityIssues: [
            {
              source: 'sonatype',
              reference: 'sonatype-2023-1001',
              cve: 'CVE-2023-35116',
              severity: 7.5,
              threatCategory: 'HIGH',
              cwe: 'CWE-502',
              url: 'https://iq.internal.bank/advisories/CVE-2023-35116',
              summary: 'Jackson Databind cyclic object graph DoS when serializing untrusted payloads.'
            }
          ]
        },
        violations: [
          {
            policyName: 'Security-High',
            policyThreatLevel: 7,
            policyThreatCategory: 'SECURITY',
            policyAction: 'warn',
            constraints: [{ conditions: [{ conditionSummary: 'Security Vulnerability Severity >= 7 (CVE-2023-35116)' }] }]
          }
        ],
        remediation: {
          versionChanges: [
            { type: 'next-non-failing', data: { component: { componentIdentifier: { coordinates: { version: '2.15.4' } } } } }
          ]
        }
      },
      {
        packageUrl: 'pkg:maven/org.yaml/snakeyaml@1.33',
        componentIdentifier: {
          format: 'maven',
          coordinates: { groupId: 'org.yaml', artifactId: 'snakeyaml', version: '1.33' }
        },
        dependencyData: {
          directDependency: false,
          parentComponentPurls: ['pkg:maven/org.springframework.boot/spring-boot-starter@2.7.18']
        },
        pathnames: ['WEB-INF/lib/snakeyaml-1.33.jar'],
        securityData: {
          securityIssues: [
            {
              source: 'cve',
              reference: 'CVE-2022-1471',
              severity: 9.8,
              threatCategory: 'CRITICAL',
              cwe: 'CWE-502',
              url: 'https://iq.internal.bank/advisories/CVE-2022-1471',
              summary: 'SnakeYAML Constructor arbitrary object instantiation RCE.'
            }
          ]
        },
        violations: [
          {
            policyName: 'Security-Critical',
            policyThreatLevel: 10,
            policyThreatCategory: 'SECURITY',
            policyAction: 'fail',
            constraints: [{ conditions: [{ conditionSummary: 'Security Vulnerability Severity >= 9 (CVE-2022-1471)' }] }]
          }
        ],
        remediation: {
          versionChanges: [
            { type: 'next-no-violations', data: { component: { componentIdentifier: { coordinates: { version: '2.2' } } } } }
          ]
        }
      },
      {
        packageUrl: 'pkg:maven/commons-httpclient/commons-httpclient@3.1',
        componentIdentifier: {
          format: 'maven',
          coordinates: { groupId: 'commons-httpclient', artifactId: 'commons-httpclient', version: '3.1' }
        },
        dependencyData: {
          directDependency: true,
          parentComponentPurls: []
        },
        pathnames: ['WEB-INF/lib/commons-httpclient-3.1.jar'],
        securityData: {
          securityIssues: [
            {
              source: 'sonatype',
              reference: 'sonatype-2015-0002',
              cve: 'CVE-2015-5262',
              severity: 7.4,
              threatCategory: 'HIGH',
              cwe: 'CWE-400',
              url: 'https://iq.internal.bank/advisories/CVE-2015-5262',
              summary: 'Legacy Commons HttpClient 3.1 is EOL with no upstream fix for SSL read timeout DoS.'
            }
          ]
        },
        violations: [
          {
            policyName: 'Architecture-EOL-Critical',
            policyThreatLevel: 9,
            policyThreatCategory: 'SECURITY',
            policyAction: 'fail',
            constraints: [{ conditions: [{ conditionSummary: 'EOL component with open CVE-2015-5262' }] }]
          }
        ],
        remediation: { versionChanges: [] }
      }
    ]
  };
}

test('iq-tier-1: repoSlug reports, PR descriptions & tiered patch packages preserve 100% of Sonatype IQ findings, form cumulative Tier 2 & isolated Tier 3 patches with self-contained contexts', async () => {
  const repoDir = createSampleMavenRepoWith3Tiers('foss-v15-repo-');
  const workspaceOut = makeTmpDir('foss-v15-workspace-');
  const iqJson = createSampleSonatypeIqReportJson();
  const iqRows = extractAllCvesFromIqReport(iqJson, {
    repoUrl: 'https://git.internal.bank/payments/payments-gateway.git',
    applicationId: 'payments-gateway',
    appName: 'payments-gateway',
    reportUrl: iqJson.reportHtmlUrl
  });

  // 1. Verify extractAllCvesFromIqReport preserved all 3 findings with full policy violations, parent PURLs & Sonatype refs!
  assert.equal(iqRows.length, 3);
  const jacksonRow = iqRows.find((r) => r.cveId === 'CVE-2023-35116');
  const snakeRow = iqRows.find((r) => r.cveId === 'CVE-2022-1471');
  const httpRow = iqRows.find((r) => r.cveId === 'CVE-2015-5262');
  assert.equal(jacksonRow.iqReference, 'sonatype-2023-1001');
  assert.ok(jacksonRow.iqDetail.policyViolations.some((v) => v.policyName === 'Security-High'));
  assert.deepEqual(snakeRow.iqDetail.parentComponentPurls, ['pkg:maven/org.springframework.boot/spring-boot-starter@2.7.18']);
  assert.equal(httpRow.iqReference, 'sonatype-2015-0002');

  // 2. Run full defaultAppWorker with emitTieredPrPackages (uncompressed to inspect every file directly)
  const res = await defaultAppWorker({
    repoUrl: 'https://git.internal.bank/payments/payments-gateway.git',
    appName: 'payments-gateway',
    applicationId: 'payments-gateway',
    repoDir,
    branch: 'main',
    rows: iqRows,
    applyQuickWins: true,
    verifyBuild: true,
    skipBuildExec: true,
    offline: true,
    emitTieredPrPackages: true,
    workspaceOutputRoot: workspaceOut,
    compressTieredPackages: false,
    removeOriginalAfterCompress: false,
    nexusVersionMap: {
      'com.fasterxml.jackson.core:jackson-databind': { availableVersions: ['2.14.0', '2.15.4'], quarantinedVersions: [] },
      'org.yaml:snakeyaml': { availableVersions: ['1.33', '2.2'], quarantinedVersions: [] },
      'commons-httpclient:commons-httpclient': { availableVersions: ['3.1'], quarantinedVersions: [] }
    },
    baselineProbe: async () => ({ passed: true, exitCode: 0, output: 'Tests run: 5, Failures: 0, Errors: 0' }),
    postBuildProbe: async () => ({ passed: true, exitCode: 0, testsExecuted: 5, output: 'Tests run: 5, Failures: 0, Errors: 0' })
  });

  const pkg = res.tieredPrPackage;
  assert.ok(pkg && !pkg.error, `Unexpected packager error: ${pkg?.error}`);
  assert.equal(pkg.accuracyAudit.passed, true, `Accuracy audit failed: ${JSON.stringify(pkg.accuracyAudit.violations)}`);
  assert.ok(pkg.accuracyAudit.checks.some((c) => c.check === 'SONATYPE_IQ_FINDINGS_PRESERVED' && c.passed));
  assert.ok(pkg.accuracyAudit.checks.some((c) => c.check === 'BUILD_FAILURE_EXPLANATION_PRESENT' && c.passed));
  assert.ok(pkg.accuracyAudit.checks.some((c) => c.check === 'TIER_PACKAGE_CONTEXT_COMPLETE' && c.passed));

  const outDir = pkg.workspaceOutputDir;
  const guideMd = fs.readFileSync(path.join(outDir, 'REPO_TIERED_REMEDIATION_GUIDE.md'), 'utf8');
  const t1Rep = fs.readFileSync(path.join(outDir, 'tier-1-quick-wins', 'TIER_1_QUICK_WINS_REPORT.md'), 'utf8');
  const t1Pr = fs.readFileSync(path.join(outDir, 'tier-1-quick-wins', 'PR_DESCRIPTION.md'), 'utf8');
  const t2Rep = fs.readFileSync(path.join(outDir, 'tier-2-track-d-major', 'TIER_2_TRACK_D_MAJOR_REPORT.md'), 'utf8');
  const t2Pr = fs.readFileSync(path.join(outDir, 'tier-2-track-d-major', 'PR_DESCRIPTION.md'), 'utf8');
  const t3Rep = fs.readFileSync(path.join(outDir, 'tier-3-track-e-nofix-eol', 'TIER_3_TRACK_E_NOFIX_EOL_REPORT.md'), 'utf8');
  const t3Pr = fs.readFileSync(path.join(outDir, 'tier-3-track-e-nofix-eol', 'PR_DESCRIPTION.md'), 'utf8');

  // 3. Assert 100% Sonatype IQ Report & Finding Provenance preservation in Guide + Tier Reports + PR Descriptions!
  for (const doc of [guideMd, t1Rep, t1Pr, t2Rep, t2Pr, t3Rep, t3Pr]) {
    assert.match(doc, /https:\/\/iq\.internal\.bank\/ui\/links\/application\/payments-gateway\/report\/rep-9001/);
  }
  assert.match(guideMd, /CVE-2023-35116.*sonatype-2023-1001/);
  assert.match(guideMd, /CVE-2022-1471/);
  assert.match(guideMd, /CVE-2015-5262.*sonatype-2015-0002/);
  assert.match(guideMd, /Security-High/);
  assert.match(guideMd, /Security-Critical/);
  assert.match(guideMd, /Architecture-EOL-Critical/);
  assert.match(t1Pr, /CVE-2023-35116/);
  assert.match(t1Pr, /sonatype-2023-1001/);
  assert.match(t2Pr, /CVE-2022-1471/);
  assert.match(t2Pr, /Track D Call-Site, Failure-Mode & Retired-Method Context/);
  assert.match(t2Pr, /spring-boot-starter@2\.7\.18/);
  assert.match(t3Pr, /CVE-2015-5262/);
  assert.match(t3Pr, /Track E Call-Site, Remove-vs-Replace & Virtual-Patch Context/);

  // 4. Assert Tiered Patch Package Isolation & Cumulative Staging!
  const t1Patch = fs.readFileSync(path.join(outDir, 'tier-1-quick-wins', 'pr-package', 'changes.patch'), 'utf8');
  const t2Patch = fs.readFileSync(path.join(outDir, 'tier-2-track-d-major', 'pr-package', 'changes.patch'), 'utf8');
  const t3Patch = fs.readFileSync(path.join(outDir, 'tier-3-track-e-nofix-eol', 'pr-package', 'changes.patch'), 'utf8');

  // Tier 1 patch bumps jackson-databind ONLY (NOT snakeyaml 2.2)
  assert.match(t1Patch, /\+.*2\.15\.4/);
  assert.doesNotMatch(t1Patch, /\+.*<version>2\.2<\/version>/);

  // Tier 2 patch is genuinely CUMULATIVE: includes BOTH Tier 1 (2.15.4) AND Tier 2 Track D major bump (snakeyaml 2.2)!
  assert.match(t2Patch, /\+.*2\.15\.4/);
  assert.match(t2Patch, /\+.*<version>2\.2<\/version>/);

  // Tier 3 patch includes Tier 1 (2.15.4) and STRICTLY EXCLUDES Tier 2 (snakeyaml 2.2)!
  assert.match(t3Patch, /\+.*2\.15\.4/);
  assert.doesNotMatch(t3Patch, /\+.*<version>2\.2<\/version>/);

  // Live repo pom.xml must remain strictly at Tier 1 (NOT contaminated by Tier 2 scratch staging!)
  const livePom = fs.readFileSync(path.join(repoDir, 'pom.xml'), 'utf8');
  assert.match(livePom, /2\.15\.4/);
  assert.match(livePom, /<version>1\.33<\/version>/);

  // Self-contained `pr-package/tier-context.json` present in all 3 tiers with preserved IQ findings & context!
  const t1Ctx = JSON.parse(fs.readFileSync(path.join(outDir, 'tier-1-quick-wins', 'pr-package', 'tier-context.json'), 'utf8'));
  const t2Ctx = JSON.parse(fs.readFileSync(path.join(outDir, 'tier-2-track-d-major', 'pr-package', 'tier-context.json'), 'utf8'));
  const t3Ctx = JSON.parse(fs.readFileSync(path.join(outDir, 'tier-3-track-e-nofix-eol', 'pr-package', 'tier-context.json'), 'utf8'));
  assert.equal(t1Ctx.sonatypeIqFindings[0].cveId, 'CVE-2023-35116');
  assert.equal(t2Ctx.trackDContext[0].cveId, 'CVE-2022-1471');
  assert.equal(t3Ctx.tier2Excluded, true);
  assert.equal(t3Ctx.trackEStrategies[0].cveId, 'CVE-2015-5262');
});

test('iq-tier-2: validateRepoBundleAccuracy fails closed when a Sonatype IQ finding is dropped or missing from reports/PRs', () => {
  const tmpOut = makeTmpDir('foss-v15-neg-');
  const audit = validateRepoBundleAccuracy({
    repoOutputDir: tmpOut,
    allFindings: [{ cveId: 'CVE-2023-35116', packageKey: 'com.fasterxml.jackson.core:jackson-databind', track: 'MINOR_OR_PATCH_UPGRADE' }],
    tier1Findings: [{ cveId: 'CVE-2023-35116', packageKey: 'com.fasterxml.jackson.core:jackson-databind', track: 'MINOR_OR_PATCH_UPGRADE' }],
    tier2Findings: [],
    tier3Findings: [],
    iqSourceFindings: [
      { cveId: 'CVE-2023-35116', packageKey: 'com.fasterxml.jackson.core:jackson-databind' },
      { cveId: 'CVE-2022-1471', packageKey: 'org.yaml:snakeyaml' }
    ]
  });
  assert.equal(audit.passed, false);
  const iqCheck = audit.checks.find((c) => c.check === 'SONATYPE_IQ_FINDINGS_PRESERVED');
  assert.equal(iqCheck.passed, false);
  assert.ok(audit.violations.some((v) => /CVE-2022-1471/.test(v)));
});

test('iq-tier-3: explainBuildOutcomeConcise distills every major build failure archetype into clear, concise plain-English diagnosis', () => {
  // 1. Nexus 403 Quarantine
  const qDiag = explainBuildOutcomeConcise({
    tierName: 'TIER-1-QUICK-WINS',
    buildStatus: 'BUILD_BLOCKED_QUARANTINE',
    passed: false,
    exitCode: 1,
    ecosystem: 'java-maven',
    logText: '[ERROR] Failed to transfer https://nexus.internal/repository/maven/org/yaml/snakeyaml/1.33/snakeyaml-1.33.jar: status code: 403, reason phrase: Forbidden - Quarantined by Sonatype Nexus Firewall'
  });
  assert.equal(qDiag.category, 'NEXUS_403_QUARANTINE');
  assert.match(qDiag.headline, /403 quarantine/i);
  assert.ok(qDiag.headline.length <= 220);

  // 2. Runtime mismatch (JDK 21 required on JDK 17 host)
  const rtDiag = explainBuildOutcomeConcise({
    tierName: 'TIER-1-QUICK-WINS',
    buildStatus: 'BUILD_FAILED',
    passed: false,
    exitCode: 1,
    ecosystem: 'java-maven',
    logText: '[ERROR] cannot access org.springframework.boot.SpringApplication\nclass file has wrong version 65.0, should be 61.0'
  });
  assert.equal(rtDiag.category, 'RUNTIME_VERSION_MISMATCH');
  assert.match(rtDiag.headline, /JDK 21/i);

  // 3. Compilation / retired API break with exact file:line
  const compDiag = explainBuildOutcomeConcise({
    tierName: 'TIER-2-TRACK-D-MAJOR',
    buildStatus: 'BUILD_FAILED',
    passed: false,
    exitCode: 1,
    ecosystem: 'java-maven',
    baselineBuildPassed: true,
    logText: '[ERROR] /repo/src/main/java/com/bank/ConfigLoader.java:[9,22] no suitable constructor found for Constructor(Class<Object>)\n[ERROR] COMPILATION ERROR'
  });
  assert.equal(compDiag.category, 'COMPILATION_OR_RETIRED_API_BREAK');
  assert.equal(compDiag.baselineContext, 'REGRESSION_AFTER_PATCH');
  assert.match(compDiag.headline, /ConfigLoader\.java:9/);

  // 4. Companion version skew (NoSuchMethodError)
  const skewDiag = explainBuildOutcomeConcise({
    tierName: 'TIER-1-QUICK-WINS',
    buildStatus: 'BUILD_FAILED',
    passed: false,
    exitCode: 1,
    ecosystem: 'java-maven',
    logText: 'java.lang.NoSuchMethodError: com.fasterxml.jackson.core.JsonFactory.streamReadConstraints()'
  });
  assert.equal(skewDiag.category, 'COMPANION_VERSION_SKEW_OR_LINKAGE');
  assert.match(skewDiag.headline, /NoSuchMethodError/);
  assert.match(skewDiag.recommendedNextAction, /companion/i);

  // 5. Unit test assertion failure + pre-existing baseline failure awareness
  const testDiag = explainBuildOutcomeConcise({
    tierName: 'TIER-1-QUICK-WINS',
    buildStatus: 'BUILD_FAILED',
    passed: false,
    exitCode: 1,
    ecosystem: 'java-maven',
    baselineBuildPassed: false,
    logText: '[ERROR] PaymentServiceTest.testFeeRounding:54 » AssertionFailedError expected: <100.50> but was: <100.5>\nTests run: 14, Failures: 1, Errors: 0'
  });
  assert.equal(testDiag.category, 'UNIT_OR_REGRESSION_TEST_FAILURE');
  assert.equal(testDiag.baselineContext, 'PRE_EXISTING_BASELINE_FAILURE');
  assert.match(testDiag.headline, /Pre-existing baseline test failure/i);
  assert.match(testDiag.headline, /PaymentServiceTest\.testFeeRounding/);

  // 6. Sandbox external cluster blocked
  const extDiag = explainBuildOutcomeConcise({
    tierName: 'TIER-1-QUICK-WINS',
    buildStatus: 'BUILD_FAILED',
    passed: false,
    exitCode: 1,
    ecosystem: 'java-maven',
    logText: '[ERROR] com.bank.KafkaClusterIT.testPublish:33 » KafkaException: Bootstrap broker kafka.internal:9092 disconnected (Connection refused)'
  });
  assert.equal(extDiag.category, 'SANDBOX_EXTERNAL_CLUSTER_BLOCKED');
  assert.match(extDiag.headline, /KafkaClusterIT/);

  // 7. Adaptive timeout exhausted
  const toDiag = explainBuildOutcomeConcise({
    tierName: 'TIER-1-QUICK-WINS',
    buildStatus: 'BUILD_TIMEOUT_EXHAUSTED',
    passed: false,
    exitCode: 124,
    ecosystem: 'java-maven',
    logText: 'Build timed out after 1800000ms'
  });
  assert.equal(toDiag.category, 'BUILD_TIMEOUT');
  assert.match(toDiag.headline, /timed out/i);
});

test('iq-tier-4: Failed build surfaces clear, concise build-failure root cause inside REPO guide, Tier 1 report, PR_DESCRIPTION.md, tier-context.json & HUMAN_REVIEW_REPORT.md', async () => {
  const repoDir = createSampleMavenRepoWith3Tiers('foss-v15-fail-repo-');
  const workspaceOut = makeTmpDir('foss-v15-fail-ws-');
  const iqJson = createSampleSonatypeIqReportJson();
  const iqRows = extractAllCvesFromIqReport(iqJson, {
    repoUrl: 'https://git.internal.bank/payments/payments-gateway.git',
    applicationId: 'payments-gateway',
    appName: 'payments-gateway',
    reportUrl: iqJson.reportHtmlUrl
  }).slice(0, 1); // Tier 1 jackson-databind only

  const res = await defaultAppWorker({
    repoUrl: 'https://git.internal.bank/payments/payments-gateway.git',
    appName: 'payments-gateway',
    applicationId: 'payments-gateway',
    repoDir,
    branch: 'main',
    rows: iqRows,
    applyQuickWins: true,
    verifyBuild: true,
    enableBuildRecovery: false,
    skipBuildExec: true,
    offline: true,
    emitTieredPrPackages: true,
    workspaceOutputRoot: workspaceOut,
    compressTieredPackages: false,
    removeOriginalAfterCompress: false,
    nexusVersionMap: {
      'com.fasterxml.jackson.core:jackson-databind': { availableVersions: ['2.14.0', '2.15.4'], quarantinedVersions: [] }
    },
    baselineProbe: async () => ({ passed: true, exitCode: 0, output: 'Tests run: 5, Failures: 0, Errors: 0' }),
    postBuildProbe: async () => ({
      passed: false,
      exitCode: 1,
      error: 'java.lang.NoSuchMethodError: com.fasterxml.jackson.core.JsonFactory.streamReadConstraints()',
      output: '[ERROR] Tests run: 5, Failures: 0, Errors: 1 - in com.bank.ConfigLoaderTest\njava.lang.NoSuchMethodError: com.fasterxml.jackson.core.JsonFactory.streamReadConstraints()'
    })
  });

  assert.equal(res.buildVerified, false);
  assert.equal(res.buildDiagnosis.category, 'COMPANION_VERSION_SKEW_OR_LINKAGE');
  assert.equal(res.buildDiagnosis.baselineContext, 'REGRESSION_AFTER_PATCH');

  const outDir = res.tieredPrPackage.workspaceOutputDir;
  assert.equal(res.tieredPrPackage.accuracyAudit.passed, true);

  const guideMd = fs.readFileSync(path.join(outDir, 'REPO_TIERED_REMEDIATION_GUIDE.md'), 'utf8');
  const t1Rep = fs.readFileSync(path.join(outDir, 'tier-1-quick-wins', 'TIER_1_QUICK_WINS_REPORT.md'), 'utf8');
  const t1Pr = fs.readFileSync(path.join(outDir, 'tier-1-quick-wins', 'PR_DESCRIPTION.md'), 'utf8');
  const t1Ctx = JSON.parse(fs.readFileSync(path.join(outDir, 'tier-1-quick-wins', 'pr-package', 'tier-context.json'), 'utf8'));
  const humanRep = fs.readFileSync(res.reviewReportPath, 'utf8');

  for (const doc of [guideMd, t1Rep, t1Pr, humanRep]) {
    assert.match(doc, /Why Build Failed|Build Failure & Verification Diagnosis Summary/);
    assert.match(doc, /NoSuchMethodError/);
    assert.match(doc, /COMPANION_VERSION_SKEW_OR_LINKAGE/);
    assert.match(doc, /Align sibling\/companion artifacts/i);
  }
  assert.match(t1Rep, /Regression triggered after applying patch/i);
  assert.match(t1Pr, /Regression triggered after applying patch/i);
  assert.equal(t1Ctx.buildDiagnosis.category, 'COMPANION_VERSION_SKEW_OR_LINKAGE');
});
