import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import * as javaAdapter from '../../adapters/java-maven/adapter.mjs';
import {
  evaluateChildSubsumption,
  evaluateParentCompatibilityBoundary,
  findStaleOverridesAfterParentUpgrade,
  matchFindingToBomRole,
  parsePomHierarchy,
  resolveCohesiveBomFamily
} from '../lib/maven-bom-resolver.mjs';
import { validateMarkdownFormat } from '../lib/markdown-lint.mjs';
import { runParallelPortfolio } from '../lib/portfolio-orchestrator.mjs';

function makeTmpDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function writeJavaFixture(dir, pomXml, javaSource = 'package com.hkbank.app;\npublic class App { public String ok() { return "ok"; } }\n') {
  fs.mkdirSync(path.join(dir, 'src', 'main', 'java', 'com', 'hkbank', 'app'), { recursive: true });
  fs.writeFileSync(path.join(dir, 'pom.xml'), pomXml, 'utf8');
  fs.writeFileSync(path.join(dir, 'src', 'main', 'java', 'com', 'hkbank', 'app', 'App.java'), javaSource, 'utf8');
}

test('parsePomHierarchy extracts <parent>, imported BOMs, managed overrides, property overrides, javaVersion, and ownership', () => {
  const pom = `<?xml version="1.0" encoding="UTF-8"?>
<project>
  <parent>
    <groupId>org.springframework.boot</groupId>
    <artifactId>spring-boot-starter-parent</artifactId>
    <version>3.5.3</version>
    <relativePath/>
  </parent>
  <groupId>com.hkbank.payments</groupId>
  <artifactId>hk-remittance-service</artifactId>
  <version>1.0.0</version>
  <properties>
    <java.version>17</java.version>
    <snakeyaml.version>1.30</snakeyaml.version>
    <spring-cloud.version>2025.0.0</spring-cloud.version>
  </properties>
  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>org.springframework.cloud</groupId>
        <artifactId>spring-cloud-dependencies</artifactId>
        <version>\${spring-cloud.version}</version>
        <type>pom</type>
        <scope>import</scope>
      </dependency>
      <dependency>
        <groupId>org.apache.commons</groupId>
        <artifactId>commons-text</artifactId>
        <version>1.10.0</version>
      </dependency>
    </dependencies>
  </dependencyManagement>
</project>`;

  const graph = parsePomHierarchy(pom);
  assert.equal(graph.parent.packageKey, 'org.springframework.boot:spring-boot-starter-parent');
  assert.equal(graph.parent.version, '3.5.3');
  assert.equal(graph.parent.ownership, 'OSS');
  assert.equal(graph.javaVersion, 17);
  assert.equal(graph.importedBoms.length, 1);
  assert.equal(graph.importedBoms[0].packageKey, 'org.springframework.cloud:spring-cloud-dependencies');
  assert.equal(graph.importedBoms[0].version, '2025.0.0');
  assert.equal(graph.importedBoms[0].propName, 'spring-cloud.version');
  assert.equal(graph.managedOverrides.length, 1);
  assert.equal(graph.managedOverrides[0].packageKey, 'org.apache.commons:commons-text');
  assert.equal(graph.propertyOverrides.length, 2);
  assert.equal(graph.propertyOverrides.find((p) => p.propertyName === 'snakeyaml.version').familyId, 'snakeyaml');
  assert.equal(resolveCohesiveBomFamily('com.fasterxml.jackson.core:jackson-databind').springBootProperty, 'jackson-bom.version');
  assert.equal(resolveCohesiveBomFamily('io.netty:netty-codec-http').springBootProperty, 'netty.version');
});

test('Java adapter fail-closed guards: parent POM / imported BOM never UNREACHABLE and never removed', async () => {
  const dir = makeTmpDir('foss-bom-guard-');
  writeJavaFixture(
    dir,
    `<project>
  <parent>
    <groupId>org.springframework.boot</groupId>
    <artifactId>spring-boot-starter-parent</artifactId>
    <version>3.5.3</version>
    <relativePath/>
  </parent>
  <groupId>com.hkbank</groupId>
  <artifactId>svc</artifactId>
  <version>1.0.0</version>
</project>`
  );

  const inv = await javaAdapter.inventory(dir, { skipMavenExec: true });
  const parentComp = inv.components.find((c) => `${c.group}:${c.name}` === 'org.springframework.boot:spring-boot-starter-parent');
  assert.ok(parentComp, 'Parent POM must be present in inventory components');
  assert.equal(parentComp.version, '3.5.3');

  const reach = await javaAdapter.reachability(
    dir,
    {
      cveId: 'CVE-2025-99901',
      packageKey: 'org.springframework.boot:spring-boot-starter-parent',
      importPrefixes: ['org.springframework.boot.nonexistent'],
      vulnerableSymbols: ['neverCalledMethod']
    },
    { coConsumers: inv.coConsumers, bomGraph: inv.bomGraph }
  );
  assert.equal(reach.status, 'REACHABLE');
  assert.equal(reach.vexEligible, false);
  assert.equal(reach.deadRemovalEligible, false);
  assert.equal(reach.bomRole, 'PARENT_POM');

  const remBlocked = await javaAdapter.remediate(dir, {
    action: 'REMOVE_DEPENDENCY',
    packageKey: 'org.springframework.boot:spring-boot-starter-parent'
  });
  assert.equal(remBlocked.applied, false);
  assert.equal(remBlocked.remediationMode, 'BLOCKED_PARENT_REMOVAL');
});

test('In-repo multi-module <parent> ownership & Compatibility-Boundary Gate & BOM_FAMILY_IMPORT_OVERRIDE', async () => {
  const root = makeTmpDir('foss-multimod-');
  const child = path.join(root, 'payments-worker');
  fs.writeFileSync(
    path.join(root, 'pom.xml'),
    `<project>
  <groupId>com.hkbank.payments</groupId>
  <artifactId>payments-aggregator</artifactId>
  <version>1.0.0</version>
  <packaging>pom</packaging>
  <modules><module>payments-worker</module></modules>
</project>`,
    'utf8'
  );
  writeJavaFixture(
    child,
    `<project>
  <parent>
    <groupId>com.hkbank.payments</groupId>
    <artifactId>payments-aggregator</artifactId>
    <version>1.0.0</version>
    <relativePath>../pom.xml</relativePath>
  </parent>
  <artifactId>payments-worker</artifactId>
</project>`
  );

  const bomGraph = parsePomHierarchy(fs.readFileSync(path.join(child, 'pom.xml'), 'utf8'), {
    repoDir: root,
    pomPath: 'payments-worker/pom.xml'
  });
  assert.equal(bomGraph.parent.ownership, 'IN_REPO');

  // Verify Compatibility-Boundary Gate blocks Tomcat 10+, Logback 1.4+, Spring Security 6+, Hibernate 6+ on Spring Boot 2.7
  const boot27Graph = parsePomHierarchy(`<project>
    <parent>
      <groupId>org.springframework.boot</groupId>
      <artifactId>spring-boot-starter-parent</artifactId>
      <version>2.7.18</version>
      <relativePath/>
    </parent>
    <properties><java.version>11</java.version></properties>
  </project>`);

  assert.equal(
    evaluateParentCompatibilityBoundary({ bomGraph: boot27Graph, childPackageKey: 'org.apache.tomcat.embed:tomcat-embed-core', targetVersion: '10.1.33' }).compatible,
    false
  );
  assert.equal(
    evaluateParentCompatibilityBoundary({ bomGraph: boot27Graph, childPackageKey: 'org.apache.tomcat.embed:tomcat-embed-core', targetVersion: '9.0.98' }).compatible,
    true
  );
  assert.equal(
    evaluateParentCompatibilityBoundary({ bomGraph: boot27Graph, childPackageKey: 'ch.qos.logback:logback-classic', targetVersion: '1.4.14' }).compatible,
    false
  );
  assert.equal(
    evaluateParentCompatibilityBoundary({ bomGraph: boot27Graph, childPackageKey: 'org.springframework.security:spring-security-web', targetVersion: '6.2.8' }).compatible,
    false
  );
  assert.equal(
    evaluateParentCompatibilityBoundary({ bomGraph: boot27Graph, childPackageKey: 'org.hibernate.orm:hibernate-core', targetVersion: '6.4.4.Final' }).compatible,
    false
  );

  // Verify BOM_FAMILY_IMPORT_OVERRIDE inserts cohesive family BOM BEFORE existing imported BOMs in <dependencyManagement>
  const plainDir = makeTmpDir('foss-bom-family-import-');
  writeJavaFixture(
    plainDir,
    `<project>
  <groupId>com.hkbank.plain</groupId>
  <artifactId>plain-netty-svc</artifactId>
  <version>1.0.0</version>
  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>com.hkbank.platform</groupId>
        <artifactId>corp-bom</artifactId>
        <version>1.0.0</version>
        <type>pom</type>
        <scope>import</scope>
      </dependency>
    </dependencies>
  </dependencyManagement>
</project>`
  );
  const famRes = await javaAdapter.remediate(plainDir, {
    action: 'UPDATE_VERSION',
    cveId: 'CVE-2025-44001',
    packageKey: 'io.netty:netty-codec-http',
    targetVersion: '4.1.115.Final',
    overrideMode: 'BOM_FAMILY_IMPORT_OVERRIDE',
    familyBom: { group: 'io.netty', artifact: 'netty-bom' },
    temporaryComment: 'FOSS-REMEDIATOR TEMPORARY OVERRIDE (CVE-2025-44001)'
  });
  assert.equal(famRes.applied, true);
  assert.equal(famRes.remediationMode, 'BOM_FAMILY_IMPORT_OVERRIDE');
  const updatedPlainPom = fs.readFileSync(path.join(plainDir, 'pom.xml'), 'utf8');
  assert.ok(
    updatedPlainPom.indexOf('netty-bom') < updatedPlainPom.indexOf('corp-bom'),
    'Family BOM import must appear BEFORE existing imported BOMs (Maven first-declaration-wins precedence)'
  );
});

test('E2E Topology 1: OSS Spring Boot Parent same-major bump subsumes child CVEs and strips stale overrides', async () => {
  const base = makeTmpDir('foss-bom-oss-e2e-');
  const repoDir = path.join(base, 'repo');
  const outDir = path.join(base, 'out');
  writeJavaFixture(
    repoDir,
    `<?xml version="1.0" encoding="UTF-8"?>
<project>
  <parent>
    <groupId>org.springframework.boot</groupId>
    <artifactId>spring-boot-starter-parent</artifactId>
    <version>3.5.3</version>
    <relativePath/>
  </parent>
  <groupId>com.hkbank.payments</groupId>
  <artifactId>hk-fast-pay</artifactId>
  <version>1.0.0</version>
  <properties>
    <java.version>17</java.version>
    <snakeyaml.version>1.30</snakeyaml.version>
  </properties>
  <dependencies>
    <dependency>
      <groupId>org.springframework.boot</groupId>
      <artifactId>spring-boot-starter-web</artifactId>
    </dependency>
  </dependencies>
</project>`,
    `package com.hkbank.app;
import org.springframework.web.bind.annotation.RestController;
import org.apache.tomcat.util.buf.UriUtil;
@RestController
public class App { public String hi() { return "ok"; } }
`
  );

  const csvPath = path.join(base, 'intake.csv');
  fs.writeFileSync(
    csvPath,
    [
      'repo_url,cve_id,package_key,installed_version,fixed_version,severity',
      'https://github.hkbank.internal/payments/hk-fast-pay,CVE-2025-88001,org.springframework.boot:spring-boot-starter-parent,3.5.3,3.5.6,HIGH',
      'https://github.hkbank.internal/payments/hk-fast-pay,CVE-2025-88002,org.apache.tomcat.embed:tomcat-embed-core,10.1.42,10.1.46,HIGH',
      'https://github.hkbank.internal/payments/hk-fast-pay,CVE-2025-88003,org.springframework:spring-web,6.2.8,6.2.11,CRITICAL'
    ].join('\n') + '\n',
    'utf8'
  );

  const res = await runParallelPortfolio({
    csvPath,
    repoMap: { 'https://github.hkbank.internal/payments/hk-fast-pay': repoDir },
    outDir,
    workRoot: path.join(outDir, 'workspaces'),
    referenceDate: '2026-12-15',
    runId: 'bom-oss-subsumption',
    skipBuildExec: true
  });

  const app = res.metrics.apps[0];
  assert.equal(app.status, 'COMPLETED');
  assert.equal(app.bomSummary.upgradedBoms.length, 1);
  assert.equal(app.bomSummary.upgradedBoms[0].targetVersion, '3.5.6');
  assert.equal(app.bomSummary.upgradedBoms[0].cleanedStaleOverrides.length, 1);
  assert.equal(app.bomSummary.upgradedBoms[0].cleanedStaleOverrides[0].propertyName, 'snakeyaml.version');
  assert.equal(app.bomSummary.subsumedCves.length, 2);

  // Verify pom.xml upgraded <parent> cleanly, stripped stale <snakeyaml.version>, and added ZERO redundant <dependencyManagement> pins!
  const patchedPom = fs.readFileSync(path.join(app.repoDir, 'pom.xml'), 'utf8');
  assert.match(patchedPom, /<parent>[\s\S]*?<version>3\.5\.6<\/version>[\s\S]*?<\/parent>/);
  assert.ok(!patchedPom.includes('<snakeyaml.version>1.30</snakeyaml.version>'), 'Stale snakeyaml override must be removed');
  assert.ok(!patchedPom.includes('<dependencyManagement>'), 'Must NOT add redundant child <dependencyManagement> overrides');

  // All 3 CVEs should be CLEARED (1 upgraded parent + 2 subsumed children)
  assert.equal(app.cves.filter((c) => c.cleared).length, 3);
  assert.equal(app.cves.find((c) => c.cveId === 'CVE-2025-88002').subsumedByParent, 'org.springframework.boot:spring-boot-starter-parent');
  assert.equal(app.cves.find((c) => c.cveId === 'CVE-2025-88003').subsumedByParent, 'org.springframework.boot:spring-boot-starter-parent');

  // Validate generated Markdown strictly
  const reviewMd = fs.readFileSync(app.reviewReportPath, 'utf8');
  assert.equal(validateMarkdownFormat(reviewMd).valid, true);
  assert.match(reviewMd, /Parent POM \/ BOM Cascade/);
  assert.match(reviewMd, /subsumed/i);
  const childDeepDive = fs.readFileSync(app.cves.find((c) => c.cveId === 'CVE-2025-88002').deepDivePath, 'utf8');
  assert.equal(validateMarkdownFormat(childDeepDive).valid, true);
  assert.match(childDeepDive, /Subsumed by Parent\/BOM Upgrade/);
});

test('E2E Topology 1B: Spring Boot 2.7 Major Parent Track D blocks incompatible Spring 6 pin & applies cohesive Jackson property override', async () => {
  const base = makeTmpDir('foss-bom-boot27-e2e-');
  const repoDir = path.join(base, 'repo');
  const outDir = path.join(base, 'out');
  writeJavaFixture(
    repoDir,
    `<?xml version="1.0" encoding="UTF-8"?>
<project>
  <parent>
    <groupId>org.springframework.boot</groupId>
    <artifactId>spring-boot-starter-parent</artifactId>
    <version>2.7.18</version>
    <relativePath/>
  </parent>
  <groupId>com.hkbank.legacy</groupId>
  <artifactId>hk-legacy-ledger</artifactId>
  <version>1.0.0</version>
  <properties>
    <java.version>11</java.version>
  </properties>
  <dependencies>
    <dependency>
      <groupId>org.springframework.boot</groupId>
      <artifactId>spring-boot-starter-web</artifactId>
    </dependency>
  </dependencies>
</project>`,
    `package com.hkbank.app;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.web.client.RestTemplate;
public class App { ObjectMapper m = new ObjectMapper(); RestTemplate rt = new RestTemplate(); }
`
  );

  const csvPath = path.join(base, 'intake.csv');
  fs.writeFileSync(
    csvPath,
    [
      'repo_url,cve_id,package_key,installed_version,fixed_version,severity',
      'https://github.hkbank.internal/legacy/hk-legacy-ledger,CVE-2025-77001,org.springframework.boot:spring-boot-starter-parent,2.7.18,3.5.6;4.0.0,CRITICAL',
      'https://github.hkbank.internal/legacy/hk-legacy-ledger,CVE-2025-77002,org.springframework:spring-web,5.3.31,6.1.6,CRITICAL',
      'https://github.hkbank.internal/legacy/hk-legacy-ledger,CVE-2025-77003,com.fasterxml.jackson.core:jackson-databind,2.13.5,2.15.4,HIGH'
    ].join('\n') + '\n',
    'utf8'
  );

  const res = await runParallelPortfolio({
    csvPath,
    repoMap: { 'https://github.hkbank.internal/legacy/hk-legacy-ledger': repoDir },
    outDir,
    workRoot: path.join(outDir, 'workspaces'),
    referenceDate: '2026-12-15',
    runId: 'bom-boot27-compat',
    skipBuildExec: true
  });

  const app = res.metrics.apps[0];
  const parentCve = app.cves.find((c) => c.cveId === 'CVE-2025-77001');
  const springWebCve = app.cves.find((c) => c.cveId === 'CVE-2025-77002');
  const jacksonCve = app.cves.find((c) => c.cveId === 'CVE-2025-77003');

  // 1. Parent routed to Track D Major (3.5.6, NOT 4.0.0 which is imminent-EOL) and NOT auto-modified
  assert.equal(parentCve.track, 'MAJOR_UPGRADE_DEEP_DIVE');
  assert.equal(parentCve.targetVersion, '3.5.6');
  assert.equal(parentCve.cleared, false);

  // 2. spring-web:6.1.6 BLOCKED by compatibility boundary guard (cannot pin Spring 6 on Boot 2.7 / Java 11!)
  assert.equal(springWebCve.compatibilityBlocked, true);
  assert.equal(springWebCve.track, 'MAJOR_UPGRADE_DEEP_DIVE');
  assert.equal(springWebCve.cleared, false);

  // 3. jackson-databind:2.15.4 safely overridden via cohesive <jackson-bom.version> property with TEMPORARY comment!
  assert.equal(jacksonCve.cleared, true);
  const patchedPom = fs.readFileSync(path.join(app.repoDir, 'pom.xml'), 'utf8');
  assert.match(patchedPom, /<parent>[\s\S]*?<version>2\.7\.18<\/version>[\s\S]*?<\/parent>/, 'Parent 2.7.18 must remain untouched');
  assert.match(patchedPom, /<jackson-bom\.version>2\.15\.4<\/jackson-bom\.version>/);
  assert.match(patchedPom, /FOSS-REMEDIATOR TEMPORARY OVERRIDE \(CVE-2025-77003\)/);
  assert.ok(!patchedPom.includes('6.1.6'), 'Unsafe Spring 6.1.6 must NOT be written into Boot 2.7 pom.xml');

  const reviewMd = fs.readFileSync(app.reviewReportPath, 'utf8');
  assert.equal(validateMarkdownFormat(reviewMd).valid, true);
  const springDeepDive = fs.readFileSync(springWebCve.deepDivePath, 'utf8');
  assert.equal(validateMarkdownFormat(springDeepDive).valid, true);
  assert.match(springDeepDive, /BLOCKED UNSAFE TACTICAL PIN/);
});

test('E2E Topology 2: Corporate Parent BOM escalation across 2 apps rolls up into 1 Platform Engineering ticket and never detaches parent', async () => {
  const base = makeTmpDir('foss-bom-corp-e2e-');
  const app1Dir = path.join(base, 'app1');
  const app2Dir = path.join(base, 'app2');
  const outDir = path.join(base, 'out');

  const corpPom = (artifactId) => `<?xml version="1.0" encoding="UTF-8"?>
<project>
  <parent>
    <groupId>com.hkbank.platform</groupId>
    <artifactId>hkbank-spring-boot-parent</artifactId>
    <version>2.4.1</version>
    <relativePath/>
  </parent>
  <groupId>com.hkbank.core</groupId>
  <artifactId>${artifactId}</artifactId>
  <version>1.0.0</version>
  <properties>
    <java.version>17</java.version>
  </properties>
  <dependencies>
    <dependency>
      <groupId>org.springframework.boot</groupId>
      <artifactId>spring-boot-starter-webflux</artifactId>
      <version>3.2.5</version>
    </dependency>
  </dependencies>
</project>`;

  writeJavaFixture(app1Dir, corpPom('hk-payments-gateway'));
  writeJavaFixture(app2Dir, corpPom('hk-fx-pricing-api'));

  const csvPath = path.join(base, 'intake.csv');
  fs.writeFileSync(
    csvPath,
    [
      'repo_url,cve_id,package_key,installed_version,fixed_version,severity',
      'https://github.hkbank.internal/core/hk-payments-gateway,CVE-2025-66001,com.hkbank.platform:hkbank-spring-boot-parent,2.4.1,,CRITICAL',
      'https://github.hkbank.internal/core/hk-payments-gateway,CVE-2025-66002,io.netty:netty-codec-http,4.1.109.Final,4.1.115.Final,HIGH',
      'https://github.hkbank.internal/core/hk-fx-pricing-api,CVE-2025-66001,com.hkbank.platform:hkbank-spring-boot-parent,2.4.1,,CRITICAL',
      'https://github.hkbank.internal/core/hk-fx-pricing-api,CVE-2025-66002,io.netty:netty-codec-http,4.1.109.Final,4.1.115.Final,HIGH'
    ].join('\n') + '\n',
    'utf8'
  );

  const res = await runParallelPortfolio({
    csvPath,
    repoMap: {
      'https://github.hkbank.internal/core/hk-payments-gateway': app1Dir,
      'https://github.hkbank.internal/core/hk-fx-pricing-api': app2Dir
    },
    outDir,
    workRoot: path.join(outDir, 'workspaces'),
    referenceDate: '2026-12-15',
    runId: 'bom-corp-rollup',
    skipBuildExec: true
  });

  // Both apps keep corporate <parent> intact AND apply Rank-1 child <dependencyManagement> cohesive netty-bom import (fail-closed on unresolved corporate parent)!
  for (const app of res.metrics.apps) {
    const pom = fs.readFileSync(path.join(app.repoDir, 'pom.xml'), 'utf8');
    assert.match(pom, /<artifactId>hkbank-spring-boot-parent<\/artifactId>/, 'Must NEVER detach corporate parent');
    assert.match(pom, /<artifactId>netty-bom<\/artifactId>[\s\S]*?<version>4\.1\.115\.Final<\/version>/, 'Netty overridden via Rank-1 cohesive family BOM import');
    assert.equal(app.bomSummary.corporateParentEscalations.length, 1);
  }

  // Executive portfolio summary rolls up the shared corporate parent cleanly
  assert.equal(res.metrics.corporateParentRollup.length, 1);
  assert.equal(res.metrics.corporateParentRollup[0].appCount, 2);
  const execMd = fs.readFileSync(res.outputs.executiveSummaryPath, 'utf8');
  assert.equal(validateMarkdownFormat(execMd).valid, true);
  assert.match(execMd, /Corporate \/ Shared Parent BOM Escalation Rollup/);
  assert.match(execMd, /hkbank-spring-boot-parent/);

  // Tickets export deduplicates the 2 app corporate-parent CVEs into ONE Platform Engineering ticket!
  const ticketsJson = JSON.parse(fs.readFileSync(res.outputs.ticketsJsonPath, 'utf8'));
  const platformTickets = ticketsJson.tickets.filter((t) => t.ticketType === 'PLATFORM_PARENT_BOM_ESCALATION');
  assert.equal(platformTickets.length, 1);
  assert.match(platformTickets[0].application, /2 apps/);
  const dupAppNoFix = ticketsJson.tickets.filter(
    (t) => t.ticketType === 'ARCHITECT_DECISION_NO_FIX' && t.cves.includes('CVE-2025-66001')
  );
  assert.equal(dupAppNoFix.length, 0, 'Rolled-up corporate parent CVE must not duplicate per-app no-fix tickets');
});

test('E2E Topology 4: Imported BOM (<scope>import</scope> with property) upgrades cleanly and subsumes child CVE', async () => {
  const base = makeTmpDir('foss-bom-import-e2e-');
  const repoDir = path.join(base, 'repo');
  const outDir = path.join(base, 'out');
  writeJavaFixture(
    repoDir,
    `<?xml version="1.0" encoding="UTF-8"?>
<project>
  <groupId>com.hkbank.treasury</groupId>
  <artifactId>hk-bond-pricer</artifactId>
  <version>1.0.0</version>
  <properties>
    <java.version>17</java.version>
    <spring-boot.version>3.5.3</spring-boot.version>
  </properties>
  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>org.springframework.boot</groupId>
        <artifactId>spring-boot-dependencies</artifactId>
        <version>\${spring-boot.version}</version>
        <type>pom</type>
        <scope>import</scope>
      </dependency>
    </dependencies>
  </dependencyManagement>
</project>`
  );

  const csvPath = path.join(base, 'intake.csv');
  fs.writeFileSync(
    csvPath,
    [
      'repo_url,cve_id,package_key,installed_version,fixed_version,severity',
      'https://github.hkbank.internal/treasury/hk-bond-pricer,CVE-2025-55001,org.springframework.boot:spring-boot-dependencies,3.5.3,3.5.6,HIGH',
      'https://github.hkbank.internal/treasury/hk-bond-pricer,CVE-2025-55002,io.netty:netty-codec-http,4.1.122.Final,4.1.127.Final,HIGH'
    ].join('\n') + '\n',
    'utf8'
  );

  const res = await runParallelPortfolio({
    csvPath,
    repoMap: { 'https://github.hkbank.internal/treasury/hk-bond-pricer': repoDir },
    outDir,
    workRoot: path.join(outDir, 'workspaces'),
    referenceDate: '2026-12-15',
    runId: 'bom-import-subsumption',
    skipBuildExec: true
  });

  const app = res.metrics.apps[0];
  const patchedPom = fs.readFileSync(path.join(app.repoDir, 'pom.xml'), 'utf8');
  assert.match(patchedPom, /<spring-boot\.version>3\.5\.6<\/spring-boot\.version>/);
  assert.equal(app.bomSummary.upgradedBoms.length, 1);
  assert.equal(app.bomSummary.subsumedCves.length, 1);
  assert.equal(app.cves.every((c) => c.cleared), true);
});
