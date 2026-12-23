import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import {
  diffEffectiveParentModels,
  discoverUpgradedParentCandidate,
  evaluateParentCompatibilityBoundary,
  findAllStaleOverridesRecursive,
  generateExternalParentPatchProposal,
  parsePomHierarchy,
  resolveEffectivePomChain,
  resolveEffectivePomChainAsync,
  selectSafeOverrideMechanism
} from '../lib/maven-bom-resolver.mjs';
import { clearFleetPomCache } from '../lib/nexus-registry.mjs';
import { remediate as remediateMaven } from '../../adapters/java-maven/adapter.mjs';
import { buildParentBomCohorts, executeParentCohortCanaryFlood } from '../lib/portfolio-scheduler.mjs';
import { buildTieredPrPackagesForRepo } from '../lib/tiered-pr-packager.mjs';
import { openCyberLedger } from '../lib/ledger-store.mjs';
import { exportExecutivePortfolioExcel } from '../lib/excel-exporter.mjs';
import { buildExecutiveDashboardData, renderExecutiveDashboardHtml } from '../lib/executive-dashboard.mjs';

function mkTmp(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

const CORP_ROOT_POM = `<project>
  <groupId>com.bank.core</groupId>
  <artifactId>bank-root-parent</artifactId>
  <version>2.0.0</version>
  <packaging>pom</packaging>
  <scm><connection>scm:git:https://github.internal/platform/bank-root-parent.git</connection></scm>
  <properties>
    <java.version>11</java.version>
    <bank.commons.version>1.9</bank.commons.version>
  </properties>
  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>org.springframework.boot</groupId>
        <artifactId>spring-boot-dependencies</artifactId>
        <version>2.7.18</version>
        <type>pom</type>
        <scope>import</scope>
      </dependency>
      <dependency>
        <groupId>org.apache.commons</groupId>
        <artifactId>commons-text</artifactId>
        <version>\${bank.commons.version}</version>
      </dependency>
    </dependencies>
  </dependencyManagement>
  <build>
    <plugins>
      <plugin>
        <groupId>org.apache.maven.plugins</groupId>
        <artifactId>maven-enforcer-plugin</artifactId>
        <version>3.4.1</version>
        <configuration>
          <rules><requireJavaVersion><version>[11,)</version></requireJavaVersion></rules>
        </configuration>
      </plugin>
    </plugins>
  </build>
</project>`;

const SPRING_BOOT_27_BOM = `<project>
  <groupId>org.springframework.boot</groupId>
  <artifactId>spring-boot-dependencies</artifactId>
  <version>2.7.18</version>
  <packaging>pom</packaging>
  <properties>
    <jackson-bom.version>2.13.5</jackson-bom.version>
    <tomcat.version>9.0.83</tomcat.version>
  </properties>
  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>com.fasterxml.jackson.core</groupId>
        <artifactId>jackson-databind</artifactId>
        <version>\${jackson-bom.version}</version>
      </dependency>
      <dependency>
        <groupId>org.apache.tomcat.embed</groupId>
        <artifactId>tomcat-embed-core</artifactId>
        <version>\${tomcat.version}</version>
      </dependency>
    </dependencies>
  </dependencyManagement>
</project>`;

const LOB_PAYMENTS_PARENT_321 = `<project>
  <parent>
    <groupId>com.bank.core</groupId>
    <artifactId>bank-root-parent</artifactId>
    <version>2.0.0</version>
  </parent>
  <groupId>com.bank.payments</groupId>
  <artifactId>payments-service-parent</artifactId>
  <version>3.2.1</version>
  <packaging>pom</packaging>
  <scm><connection>scm:git:https://github.internal/payments/payments-service-parent.git</connection></scm>
  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>io.netty</groupId>
        <artifactId>netty-codec-http</artifactId>
        <version>4.1.100.Final</version>
      </dependency>
    </dependencies>
  </dependencyManagement>
</project>`;

const LOB_PAYMENTS_PARENT_327 = `<project>
  <parent>
    <groupId>com.bank.core</groupId>
    <artifactId>bank-root-parent</artifactId>
    <version>2.0.0</version>
  </parent>
  <groupId>com.bank.payments</groupId>
  <artifactId>payments-service-parent</artifactId>
  <version>3.2.7</version>
  <packaging>pom</packaging>
  <properties>
    <bank.commons.version>1.12.0</bank.commons.version>
  </properties>
  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>org.apache.commons</groupId>
        <artifactId>commons-text</artifactId>
        <version>\${bank.commons.version}</version>
      </dependency>
      <dependency>
        <groupId>com.fasterxml.jackson.core</groupId>
        <artifactId>jackson-databind</artifactId>
        <version>2.17.2</version>
      </dependency>
      <dependency>
        <groupId>io.netty</groupId>
        <artifactId>netty-codec-http</artifactId>
        <version>4.1.115.Final</version>
      </dependency>
    </dependencies>
  </dependencyManagement>
</project>`;

const CHILD_APP_POM = `<project>
  <parent>
    <groupId>com.bank.payments</groupId>
    <artifactId>payments-service-parent</artifactId>
    <version>3.2.1</version>
    <relativePath/>
  </parent>
  <artifactId>fx-settlement-service</artifactId>
  <dependencies>
    <dependency>
      <groupId>com.fasterxml.jackson.core</groupId>
      <artifactId>jackson-databind</artifactId>
    </dependency>
    <dependency>
      <groupId>org.apache.commons</groupId>
      <artifactId>commons-text</artifactId>
    </dependency>
  </dependencies>
</project>`;

const POM_MAP = {
  'com.bank.payments:payments-service-parent@3.2.1': LOB_PAYMENTS_PARENT_321,
  'com.bank.payments:payments-service-parent@3.2.7': LOB_PAYMENTS_PARENT_327,
  'com.bank.core:bank-root-parent@2.0.0': CORP_ROOT_POM,
  'org.springframework.boot:spring-boot-dependencies@2.7.18': SPRING_BOOT_27_BOM
};

test('parent-1: N-level Effective-BOM resolver populates grandparents, inherited JDK 11, Spring Boot 2.x, and exact managedOriginMap', () => {
  const childGraph = parsePomHierarchy(CHILD_APP_POM);
  assert.equal(childGraph.javaVersion, null, 'Child POM itself omits <java.version>');

  const model = resolveEffectivePomChain(childGraph, { pomMap: POM_MAP });
  assert.equal(model.effectiveJavaVersion, 11, 'Must inherit <java.version>11</java.version> 2 hops up from bank-root-parent');
  assert.equal(model.effectiveSpringBootLine?.major, 2, 'Must detect Spring Boot 2.7.18 imported inside grandparent');
  assert.ok(model.grandparents.some((g) => g.packageKey === 'com.bank.core:bank-root-parent'));
  assert.equal(model.scmRepoUrl, 'https://github.internal/payments/payments-service-parent.git');
  assert.ok(model.enforcerRules.some((r) => r.rule === 'requireJavaVersion'));

  // Verify exact originKind distinction (the Maven precedence core!)
  assert.equal(model.managedOriginMap['org.apache.commons:commons-text']?.originKind, 'INHERITED_PROPERTY');
  assert.equal(model.managedOriginMap['org.apache.commons:commons-text']?.propName, 'bank.commons.version');
  assert.equal(model.managedOriginMap['io.netty:netty-codec-http']?.originKind, 'PARENT_LITERAL_DM');
  assert.equal(model.managedOriginMap['com.fasterxml.jackson.core:jackson-databind']?.originKind, 'IMPORTED_BOM');

  // Jakarta compatibility gate MUST catch Spring Framework 6+ via inherited JDK 11 / Boot 2.x!
  const boundary = evaluateParentCompatibilityBoundary({
    bomGraph: childGraph,
    effectiveModel: model,
    childPackageKey: 'org.springframework:spring-web',
    targetVersion: '6.1.14'
  });
  assert.equal(boundary.compatible, false);
  assert.match(boundary.reason, /Jakarta EE 9\+|Java 17\+/);
});

test('parent-2: Precedence-safe override selection blocks silent property overrides on IMPORTED_BOM and pins non-BOM families atomically', async () => {
  const childGraph = parsePomHierarchy(CHILD_APP_POM);
  const model = resolveEffectivePomChain(childGraph, { pomMap: POM_MAP });

  // 1. Jackson is managed inside an IMPORTED BOM (spring-boot-dependencies) -> MUST NOT use <jackson-bom.version> property!
  const jacksonDecision = selectSafeOverrideMechanism({
    bomGraph: childGraph,
    effectiveModel: model,
    childPackageKey: 'com.fasterxml.jackson.core:jackson-databind'
  });
  assert.equal(jacksonDecision.recommendedOverrideMode, 'BOM_FAMILY_IMPORT_OVERRIDE');
  assert.equal(jacksonDecision.recommendedProperty, null);

  // 2. commons-text is managed via ancestor property ${bank.commons.version} -> MUST use exact ancestor property!
  const commonsDecision = selectSafeOverrideMechanism({
    bomGraph: childGraph,
    effectiveModel: model,
    childPackageKey: 'org.apache.commons:commons-text'
  });
  assert.equal(commonsDecision.recommendedOverrideMode, 'BOM_FAMILY_PROPERTY_OVERRIDE');
  assert.equal(commonsDecision.recommendedProperty, 'bank.commons.version');

  // 3. Tomcat is a non-BOM cohesive family managed via IMPORTED_BOM -> MUST pin all present siblings atomically!
  const tomcatComponents = [
    { group: 'org.apache.tomcat.embed', name: 'tomcat-embed-core', version: '9.0.83' },
    { group: 'org.apache.tomcat.embed', name: 'tomcat-embed-el', version: '9.0.83' },
    { group: 'org.apache.tomcat.embed', name: 'tomcat-embed-websocket', version: '9.0.83' }
  ];
  const tomcatDecision = selectSafeOverrideMechanism({
    bomGraph: childGraph,
    effectiveModel: model,
    childPackageKey: 'org.apache.tomcat.embed:tomcat-embed-core',
    components: tomcatComponents
  });
  assert.equal(tomcatDecision.recommendedOverrideMode, 'COHESIVE_FAMILY_ATOMIC_DM_PINS');
  assert.equal(tomcatDecision.atomicFamilyArtifacts.length, 3);

  // Execute COHESIVE_FAMILY_ATOMIC_DM_PINS in a temp repo and verify XML output!
  const tmpRepo = mkTmp('foss-atomic-dm-');
  try {
    fs.writeFileSync(path.join(tmpRepo, 'pom.xml'), CHILD_APP_POM, 'utf8');
    const remRes = await remediateMaven(tmpRepo, {
      action: 'UPDATE_VERSION',
      cveId: 'CVE-2024-50379',
      packageKey: 'org.apache.tomcat.embed:tomcat-embed-core',
      targetVersion: '9.0.98',
      overrideMode: tomcatDecision.recommendedOverrideMode,
      atomicFamilyArtifacts: tomcatDecision.atomicFamilyArtifacts
    });
    assert.equal(remRes.applied, true);
    assert.equal(remRes.remediationMode, 'COHESIVE_FAMILY_ATOMIC_DM_PINS');
    assert.equal(remRes.pinnedArtifacts.length, 3);
    const updatedPom = fs.readFileSync(path.join(tmpRepo, 'pom.xml'), 'utf8');
    assert.match(updatedPom, /FOSS-TACTICAL-OVERRIDE/);
    assert.match(updatedPom, /tomcat-embed-core[\s\S]*?9\.0\.98/);
    assert.match(updatedPom, /tomcat-embed-el[\s\S]*?9\.0\.98/);
    assert.match(updatedPom, /tomcat-embed-websocket[\s\S]*?9\.0\.98/);
  } finally {
    fs.rmSync(tmpRepo, { recursive: true, force: true });
  }
});

test('parent-3: Invisible Nexus parent discovery (Case 1) + recursive multi-module stale-override scrubbing preserving ${revision}', async () => {
  clearFleetPomCache();
  const childGraph = parsePomHierarchy(CHILD_APP_POM);
  const currentModel = await resolveEffectivePomChainAsync(childGraph, { pomMap: POM_MAP });

  // Discover newer published parent 3.2.7 in Nexus (ignoring quarantined 3.2.8)
  const discovery = await discoverUpgradedParentCandidate({
    parentArtifact: childGraph.parent,
    currentEffectiveModel: currentModel,
    childFindings: [
      { cveId: 'CVE-2022-42889', packageKey: 'org.apache.commons:commons-text', minFixedVersion: '1.10.0' },
      { cveId: 'CVE-2024-47535', packageKey: 'io.netty:netty-codec-http', minFixedVersion: '4.1.115.Final' }
    ],
    nexusVersionMap: {
      'com.bank.payments:payments-service-parent': {
        availableVersions: ['3.2.1', '3.2.7', '3.2.8'],
        quarantinedVersions: ['3.2.8']
      }
    },
    pomMap: POM_MAP
  });
  assert.equal(discovery.found, true);
  assert.equal(discovery.availability, 'IN_NEXUS');
  assert.equal(discovery.recommendedTier, 'TIER_1_QUICK_WIN');
  assert.equal(discovery.candidate.targetVersion, '3.2.7');
  assert.equal(discovery.candidate.subsumedCount, 2);

  // Build multi-module reactor with ALL 4 classes of stale child overrides + ${revision} (must stay!)
  const tmpRepo = mkTmp('foss-reactor-scrub-');
  try {
    fs.mkdirSync(path.join(tmpRepo, 'service-core'), { recursive: true });
    fs.writeFileSync(
      path.join(tmpRepo, 'pom.xml'),
      `<project>
  <parent>
    <groupId>com.bank.payments</groupId>
    <artifactId>payments-service-parent</artifactId>
    <version>3.2.1</version>
    <relativePath/>
  </parent>
  <artifactId>fx-reactor</artifactId>
  <version>\${revision}</version>
  <packaging>pom</packaging>
  <modules><module>service-core</module></modules>
  <properties>
    <revision>1.0.0-SNAPSHOT</revision>
    <!-- FOSS-TACTICAL-OVERRIDE: old hotfix -->
    <bank.commons.version>1.10.0</bank.commons.version>
  </properties>
  <dependencyManagement>
    <dependencies>
      <!-- FOSS-TACTICAL-OVERRIDE: old jackson bom -->
      <dependency>
        <groupId>com.fasterxml.jackson</groupId>
        <artifactId>jackson-bom</artifactId>
        <version>2.15.4</version>
        <type>pom</type>
        <scope>import</scope>
      </dependency>
      <dependency>
        <groupId>io.netty</groupId>
        <artifactId>netty-codec-http</artifactId>
        <version>4.1.108.Final</version>
      </dependency>
    </dependencies>
  </dependencyManagement>
</project>`,
      'utf8'
    );
    fs.writeFileSync(
      path.join(tmpRepo, 'service-core', 'pom.xml'),
      `<project>
  <parent>
    <groupId>com.bank.payments</groupId>
    <artifactId>fx-reactor</artifactId>
    <version>\${revision}</version>
  </parent>
  <artifactId>service-core</artifactId>
  <dependencies>
    <dependency>
      <groupId>com.fasterxml.jackson.core</groupId>
      <artifactId>jackson-databind</artifactId>
      <version>2.14.2</version>
    </dependency>
    <dependency>
      <groupId>com.bank.payments</groupId>
      <artifactId>service-api</artifactId>
      <version>\${revision}</version>
    </dependency>
  </dependencies>
</project>`,
      'utf8'
    );

    const remRes = await remediateMaven(tmpRepo, {
      action: 'UPDATE_PARENT_VERSION',
      packageKey: 'com.bank.payments:payments-service-parent',
      targetVersion: '3.2.7',
      effectiveNewParentModel: discovery.candidate.effectiveModel
    });

    assert.equal(remRes.applied, true);
    assert.ok(remRes.changedFiles.includes('pom.xml'));
    assert.ok(remRes.changedFiles.includes('service-core/pom.xml'), 'Must recursively scrub child module pom.xml');
    assert.equal(remRes.cleanedStaleOverrides.length, 4, `Expected 4 stale overrides scrubbed, got ${remRes.cleanedStaleOverrides.length}`);

    const rootAfter = fs.readFileSync(path.join(tmpRepo, 'pom.xml'), 'utf8');
    const subAfter = fs.readFileSync(path.join(tmpRepo, 'service-core', 'pom.xml'), 'utf8');
    assert.match(rootAfter, /<version>3\.2\.7<\/version>/);
    assert.ok(!rootAfter.includes('<bank.commons.version>1.10.0</bank.commons.version>'), 'Stale custom property removed');
    assert.ok(!rootAfter.includes('jackson-bom'), 'Stale child family BOM import removed');
    assert.ok(!rootAfter.includes('4.1.108.Final'), 'Stale child DM pin removed');
    assert.match(rootAfter, /<revision>1\.0\.0-SNAPSHOT<\/revision>/, 'CI-friendly ${revision} MUST be preserved');
    assert.ok(!subAfter.includes('2.14.2'), 'Stale explicit <version> in submodule stripped');
    assert.match(subAfter, /<version>\$\{revision\}<\/version>/, 'Submodule ${revision} MUST be preserved');
  } finally {
    fs.rmSync(tmpRepo, { recursive: true, force: true });
  }
});

test('parent-4: Stratified Canary-Gated Flood Scheduler across 12 Java repos (Green Flood, Circuit-Break + Codemod, and Legacy JDK Split)', async () => {
  const nodes = Array.from({ length: 12 }, (_, i) => ({
    repoUrl: `https://github.internal/payments/svc-${i + 1}`,
    appName: `svc-${i + 1}`,
    ecosystem: 'java-maven',
    parentKey: 'com.bank.payments:payments-service-parent',
    parentVersion: '3.2.1',
    cveCount: i === 1 ? 14 : 3,
    moduleCount: i === 2 ? 5 : 0,
    overrideCount: i === 2 ? 6 : 0,
    javaVersion: i === 3 || i === 10 || i === 11 ? 11 : 17,
    historicalDurationMs: i === 0 ? 8000 : 30000 + i * 1000
  }));

  const cohorts = buildParentBomCohorts(nodes, { canaryThreshold: 5, maxCanaries: 4 });
  assert.equal(cohorts.length, 1);
  const cohort = cohorts[0];
  assert.equal(cohort.needsCanaryGate, true);
  assert.equal(cohort.canaries.length, 4);
  assert.equal(cohort.floodMembers.length, 8);
  assert.deepEqual(
    cohort.canaries.map((c) => c.canaryReason),
    ['FASTEST_SMOKE', 'HIGHEST_SURFACE', 'COMPLEX_MULTIMODULE_OR_OVERRIDES', 'OLDEST_JDK_OR_COMPAT_EDGE']
  );

  // Path A: 100% green canaries -> speculative pre-warm + flood-release all 8 remaining repos
  const preWarmed = [];
  const resGreen = await executeParentCohortCanaryFlood({
    cohort,
    preWarmFloodMemberFn: async (r) => preWarmed.push(r.appName),
    runCanaryFn: async (c) => ({ appName: c.appName, passed: true }),
    runFloodMemberFn: async (r) => ({ appName: r.appName, passed: true }),
    maxConcurrency: 4
  });
  assert.equal(resGreen.mode, 'CANARY_FLOOD_RELEASED');
  assert.equal(preWarmed.length, 8);
  assert.equal(resGreen.floodResults.length, 8);
  assert.equal(resGreen.canaryCertificate.passRatePct, 100);

  // Path B: Shared failure -> circuit-breaks flood, invokes 1x Architect/Codemod distillation, re-runs canaries & floods with 0-token codemod
  let failureCallbacks = 0;
  const floodCodemodsSeen = [];
  const resCodemod = await executeParentCohortCanaryFlood({
    cohort,
    runCanaryFn: async (c, ctx) => ({
      appName: c.appName,
      passed: Boolean(ctx.distilledCodemod),
      errorSignature: ctx.distilledCodemod ? null : 'SNAKEYAML_CONSTRUCTOR_RETIRED'
    }),
    onCanaryFailureFn: async ({ sharedErrorSignature }) => {
      failureCallbacks += 1;
      assert.equal(sharedErrorSignature, 'SNAKEYAML_CONSTRUCTOR_RETIRED');
      return { action: 'APPLY_DISTILLED_CODEMOD', codemod: { id: 'snakeyaml-2x-loader-options' } };
    },
    runFloodMemberFn: async (r, ctx) => {
      floodCodemodsSeen.push(ctx.distilledCodemod?.id);
      return { appName: r.appName, passed: true };
    }
  });
  assert.equal(failureCallbacks, 1, 'Failure reasoner must run ONCE per cohort, not 12 times');
  assert.equal(resCodemod.mode, 'CANARY_FLOOD_RELEASED');
  assert.equal(resCodemod.floodResults.length, 8);
  assert.ok(floodCodemodsSeen.every((id) => id === 'snakeyaml-2x-loader-options'));

  // Path C: Isolated legacy JDK-11 canary failure while 3 JDK-17 canaries pass -> auto-splits cohort!
  const resSplit = await executeParentCohortCanaryFlood({
    cohort,
    runCanaryFn: async (c) => ({ appName: c.appName, passed: c.javaVersion >= 17 }),
    runFloodMemberFn: async (r) => ({ appName: r.appName, passed: true })
  });
  assert.equal(resSplit.mode, 'CANARY_SPLIT_COHORT');
  assert.equal(resSplit.splitCohort, true);
  assert.equal(resSplit.isolatedLegacyRepos.length, 2, '2 remaining JDK-11 flood repos must isolate cleanly');
  assert.equal(resSplit.floodResults.length, 6, '6 modern JDK-17 flood repos must still ship on Tier 1');
});

test('parent-5: 2-Phase Release Delivery (Canary Certificate + Phase B Banner), Parent Patch Proposal, SQLite Leverage, Excel Sheet & Dashboard Tab', async () => {
  const tmpBase = mkTmp('foss-parent-deliv-');
  try {
    // 1. External parent patch proposal
    const childGraph = parsePomHierarchy(CHILD_APP_POM);
    const model = resolveEffectivePomChain(childGraph, { pomMap: POM_MAP });
    const proposal = generateExternalParentPatchProposal({
      parentKey: 'com.bank.payments:payments-service-parent',
      currentVersion: '3.2.1',
      childFixes: [
        { cveId: 'CVE-2022-42889', packageKey: 'org.apache.commons:commons-text', targetVersion: '1.12.0', findingCount: 18 },
        { cveId: 'CVE-2024-47535', packageKey: 'io.netty:netty-codec-http', targetVersion: '4.1.115.Final', findingCount: 18 }
      ],
      effectiveParentModel: model,
      affectedRepos: Array.from({ length: 18 }, (_, i) => `svc-${i + 1}`)
    });
    assert.equal(proposal.leverageMultiplier, 18);
    assert.equal(proposal.totalFindingsCleared, 36);
    assert.match(proposal.proposedPomPatchXml, /<bank\.commons\.version>1\.12\.0<\/bank\.commons\.version>/);
    assert.match(proposal.proposedPomPatchXml, /netty-bom/);

    // 2. Phase-A Parent Repo Package emits CANARY_VERIFICATION_CERTIFICATE.md; Phase-B Child emits WAIT_FOR_UPSTREAM_RELEASE
    const wsRoot = path.join(tmpBase, 'workspace');
    const parentPkg = await buildTieredPrPackagesForRepo({
      repoSlug: 'payments-service-parent',
      ecosystem: 'java-maven',
      workspaceOutputRoot: wsRoot,
      findings: [{ cveId: 'CVE-2022-42889', packageKey: 'org.apache.commons:commons-text', installedVersion: '1.9', targetVersion: '1.12.0', track: 'MINOR_OR_PATCH_UPGRADE', severity: 'CRITICAL', cleared: true }],
      tier1Files: { 'pom.xml': LOB_PAYMENTS_PARENT_327 },
      tier1BuildStatus: 'BUILD_PASSED',
      canaryCertificate: {
        parentKey: 'com.bank.payments:payments-service-parent',
        parentVersion: '3.2.8',
        totalCanaries: 4,
        passedCanaries: 4,
        passRatePct: 100,
        floodReleasedCount: 14,
        isolatedLegacyCount: 0,
        canariesTested: [{ appName: 'svc-1', reason: 'FASTEST_SMOKE', javaVersion: 17, passed: true }]
      },
      compress: false
    });
    assert.ok(fs.existsSync(path.join(parentPkg.workspaceOutputDir, 'CANARY_VERIFICATION_CERTIFICATE.md')));

    const childPkg = await buildTieredPrPackagesForRepo({
      repoSlug: 'fx-settlement-service',
      ecosystem: 'java-maven',
      workspaceOutputRoot: wsRoot,
      findings: [{ cveId: 'CVE-2022-42889', packageKey: 'org.apache.commons:commons-text', installedVersion: '1.9', targetVersion: '1.12.0', track: 'MINOR_OR_PATCH_UPGRADE', severity: 'CRITICAL', cleared: true }],
      tier1Files: { 'pom.xml': CHILD_APP_POM },
      tier1BuildStatus: 'BUILD_PASSED',
      parentReleaseContext: {
        role: 'CHILD_CONSUMER',
        parentKey: 'com.bank.payments:payments-service-parent',
        fromVersion: '3.2.1',
        targetVersion: '3.2.8',
        availability: 'WAIT_FOR_UPSTREAM_RELEASE',
        cleanedStaleOverrides: [{ file: 'service-core/pom.xml', packageKey: 'com.fasterxml.jackson.core:jackson-databind' }]
      },
      compress: false
    });
    const t1Report = fs.readFileSync(path.join(childPkg.workspaceOutputDir, 'tier-1-quick-wins', 'TIER_1_QUICK_WINS_REPORT.md'), 'utf8');
    assert.match(t1Report, /WAIT_FOR_UPSTREAM_RELEASE/);
    assert.match(t1Report, /curl -sf/);
    assert.match(t1Report, /service-core\/pom\.xml/);

    // 3. SQLite parent_bom_cohorts persistence + Excel Parent BOM Leverage sheet + Executive Dashboard tab
    const dbPath = path.join(tmpBase, 'ledger.sqlite');
    const ledger = openCyberLedger(null, { dbPath });
    try {
      ledger.recordParentBomCohorts({
        runId: 'run-parent-1',
        snapshotDate: '2026-12-23',
        cohorts: [
          {
            parentKey: 'com.bank.payments:payments-service-parent',
            installedVersion: '3.2.1',
            recommendedVersion: '3.2.7',
            availability: 'IN_NEXUS',
            scmRepoUrl: proposal.scmRepoUrl,
            affectedReposCount: 18,
            subsumedCvesCount: 36,
            criticalHighCleared: 28,
            staleOverridesCleaned: 11,
            canaryPassRatePct: 100,
            leverageMultiplier: 18,
            proposedPomPatchXml: proposal.proposedPomPatchXml
          }
        ]
      });
      const q = ledger.queryParentBomLeverage({ runId: 'run-parent-1' });
      assert.equal(q.cohorts.length, 1);
      assert.equal(q.cohorts[0].leverageMultiplier, 18);
      assert.equal(q.cohorts[0].staleOverridesCleaned, 11);
    } finally {
      ledger.close();
    }

    const xlsxPath = path.join(tmpBase, 'EXECUTIVE_CVE_BREAKDOWN.xlsx');
    const xlsxRes = exportExecutivePortfolioExcel(xlsxPath, {
      runId: 'run-parent-1',
      totalApps: 18,
      apps: [{ appName: 'fx-settlement-service', ecosystem: 'java-maven', cves: [] }],
      parentBomCohorts: [
        {
          parentKey: 'com.bank.payments:payments-service-parent',
          installedVersion: '3.2.1',
          recommendedVersion: '3.2.7',
          availability: 'IN_NEXUS',
          affectedReposCount: 18,
          leverageMultiplier: 18,
          subsumedCvesCount: 36,
          criticalHighCleared: 28,
          staleOverridesCleaned: 11,
          canaryPassRatePct: 100
        }
      ]
    });
    assert.ok(fs.existsSync(xlsxPath));
    assert.ok((xlsxRes.sheetNames || []).length >= 7, 'Must include dedicated Parent BOM Leverage Excel sheet');
    assert.ok((xlsxRes.sheetNames || []).includes('Parent BOM Leverage'));

    const dashData = await buildExecutiveDashboardData(dbPath);
    assert.equal(dashData.parentBomCohorts.length, 1);
    assert.equal(dashData.parentBomCohorts[0].leverageMultiplier, 18);
    const html = renderExecutiveDashboardHtml(dashData, { mode: 'static' });
    assert.match(html, /Parent BOM Leverage/);
    assert.match(html, /payments-service-parent/);
  } finally {
    fs.rmSync(tmpBase, { recursive: true, force: true });
  }
});
