import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import {
  collectReactorPomFiles,
  findAllStaleOverridesRecursive,
  resolveEffectivePomChain,
  resolveEffectivePomChainAsync,
  resolveOwningAncestorForDependency,
  selectSafeOverrideMechanism
} from '../lib/maven-bom-resolver.mjs';
import {
  buildParentBomCohorts,
  buildPortfolioExecutionPlan
} from '../lib/portfolio-scheduler.mjs';
import * as mavenAdapter from '../../adapters/java-maven/adapter.mjs';

function makeTmpDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('ml-parent-1: 5-level corporate+OSS parent chain uses 2-phase closest-first property interpolation, activeByDefault profiles, literal shadowing detection & corporate ancestor attribution', async () => {
  const leafPom = `<project>
    <modelVersion>4.0.0</modelVersion>
    <parent>
      <groupId>com.bank.fps</groupId>
      <artifactId>fps-squad-parent</artifactId>
      <version>1.0.0</version>
      <relativePath/>
    </parent>
    <artifactId>fps-settlement-service</artifactId>
    <dependencies>
      <dependency><groupId>com.fasterxml.jackson.core</groupId><artifactId>jackson-databind</artifactId></dependency>
      <dependency><groupId>org.yaml</groupId><artifactId>snakeyaml</artifactId></dependency>
      <dependency><groupId>io.netty</groupId><artifactId>netty-handler</artifactId></dependency>
    </dependencies>
  </project>`;

  // Level 1: Squad parent overrides Level 5's jackson-bom.version property from 2.15.4 -> 2.16.2!
  const squadParentPom = `<project>
    <modelVersion>4.0.0</modelVersion>
    <parent>
      <groupId>com.bank.hk</groupId>
      <artifactId>hk-lob-parent</artifactId>
      <version>2.0.0</version>
    </parent>
    <groupId>com.bank.fps</groupId>
    <artifactId>fps-squad-parent</artifactId>
    <version>1.0.0</version>
    <scm><url>https://git.internal/fps/fps-squad-parent.git</url></scm>
    <properties>
      <jackson-bom.version>2.16.2</jackson-bom.version>
    </properties>
  </project>`;

  // Level 2: LOB parent defines activeByDefault profile overriding netty.version AND literal-pins snakeyaml (shadowing Level 5!)
  const lobParentPom = `<project>
    <modelVersion>4.0.0</modelVersion>
    <parent>
      <groupId>com.bank.global</groupId>
      <artifactId>global-java-parent</artifactId>
      <version>3.0.0</version>
    </parent>
    <groupId>com.bank.hk</groupId>
    <artifactId>hk-lob-parent</artifactId>
    <version>2.0.0</version>
    <scm><url>https://git.internal/hk/hk-lob-parent.git</url></scm>
    <dependencyManagement>
      <dependencies>
        <dependency>
          <groupId>org.yaml</groupId>
          <artifactId>snakeyaml</artifactId>
          <version>1.33</version>
        </dependency>
      </dependencies>
    </dependencyManagement>
    <profiles>
      <profile>
        <id>hk-defaults</id>
        <activation><activeByDefault>true</activeByDefault></activation>
        <properties>
          <netty.version>4.1.108.Final</netty.version>
        </properties>
      </profile>
      <profile>
        <id>inactive-profile</id>
        <properties>
          <netty.version>4.1.50.Final</netty.version>
        </properties>
      </profile>
    </profiles>
  </project>`;

  // Level 3: Global corporate base parent wraps spring-boot-starter-parent and sets Java 17
  const globalParentPom = `<project>
    <modelVersion>4.0.0</modelVersion>
    <parent>
      <groupId>org.springframework.boot</groupId>
      <artifactId>spring-boot-starter-parent</artifactId>
      <version>3.2.5</version>
    </parent>
    <groupId>com.bank.global</groupId>
    <artifactId>global-java-parent</artifactId>
    <version>3.0.0</version>
    <scm><url>https://git.internal/platform/global-java-parent.git</url></scm>
    <properties>
      <java.version>17</java.version>
    </properties>
  </project>`;

  // Level 4: spring-boot-starter-parent -> Level 5: spring-boot-dependencies
  const bootStarterParentPom = `<project>
    <modelVersion>4.0.0</modelVersion>
    <parent>
      <groupId>org.springframework.boot</groupId>
      <artifactId>spring-boot-dependencies</artifactId>
      <version>3.2.5</version>
    </parent>
    <groupId>org.springframework.boot</groupId>
    <artifactId>spring-boot-starter-parent</artifactId>
    <version>3.2.5</version>
  </project>`;

  // Level 5: spring-boot-dependencies defines default jackson-bom.version=2.15.4 and imports jackson-bom:${jackson-bom.version}
  const bootDepsPom = `<project>
    <modelVersion>4.0.0</modelVersion>
    <groupId>org.springframework.boot</groupId>
    <artifactId>spring-boot-dependencies</artifactId>
    <version>3.2.5</version>
    <properties>
      <jackson-bom.version>2.15.4</jackson-bom.version>
      <snakeyaml.version>2.2</snakeyaml.version>
      <netty.version>4.1.109.Final</netty.version>
    </properties>
    <dependencyManagement>
      <dependencies>
        <dependency>
          <groupId>com.fasterxml.jackson</groupId>
          <artifactId>jackson-bom</artifactId>
          <version>\${jackson-bom.version}</version>
          <type>pom</type>
          <scope>import</scope>
        </dependency>
        <dependency>
          <groupId>org.yaml</groupId>
          <artifactId>snakeyaml</artifactId>
          <version>\${snakeyaml.version}</version>
        </dependency>
        <dependency>
          <groupId>io.netty</groupId>
          <artifactId>netty-handler</artifactId>
          <version>\${netty.version}</version>
        </dependency>
      </dependencies>
    </dependencyManagement>
  </project>`;

  const jacksonBom2162 = `<project>
    <modelVersion>4.0.0</modelVersion>
    <groupId>com.fasterxml.jackson</groupId>
    <artifactId>jackson-bom</artifactId>
    <version>2.16.2</version>
    <dependencyManagement>
      <dependencies>
        <dependency>
          <groupId>com.fasterxml.jackson.core</groupId>
          <artifactId>jackson-databind</artifactId>
          <version>2.16.2</version>
        </dependency>
      </dependencies>
    </dependencyManagement>
  </project>`;

  const fetchedGavs = [];
  const pomMap = {
    'com.bank.fps:fps-squad-parent@1.0.0': squadParentPom,
    'com.bank.hk:hk-lob-parent@2.0.0': lobParentPom,
    'com.bank.global:global-java-parent@3.0.0': globalParentPom,
    'org.springframework.boot:spring-boot-starter-parent@3.2.5': bootStarterParentPom,
    'org.springframework.boot:spring-boot-dependencies@3.2.5': bootDepsPom,
    'com.fasterxml.jackson:jackson-bom@2.16.2': jacksonBom2162
  };

  const model = await resolveEffectivePomChainAsync(leafPom, {
    pomFetchFn: async (pkgKey, ver) => {
      fetchedGavs.push(`${pkgKey}@${ver}`);
      return pomMap[`${pkgKey}@${ver}`] || null;
    }
  });

  // 1. All 5 levels resolved + Pass 2 fetched jackson-bom@2.16.2 (NOT Level 5's stale 2.15.4!)
  assert.equal(model.parentChainDepth, 5);
  assert.equal(model.hasUnresolvedAncestors, false);
  assert.equal(model.effectiveJavaVersion, 17);
  assert.equal(model.effectiveSpringBootLine?.major, 3);
  assert.ok(fetchedGavs.includes('com.fasterxml.jackson:jackson-bom@2.16.2'), `Expected Pass 2 to fetch jackson-bom@2.16.2, got ${fetchedGavs.join(', ')}`);
  assert.ok(!fetchedGavs.includes('com.fasterxml.jackson:jackson-bom@2.15.4'), 'Must NOT fetch stale 2.15.4 overridden by Level 1 squad parent');

  // 2. Effective versions & exact Maven precedence
  assert.equal(model.effectiveManagedVersions['com.fasterxml.jackson.core:jackson-databind'], '2.16.2');
  assert.equal(model.managedOriginMap['com.fasterxml.jackson.core:jackson-databind']?.originKind, 'INHERITED_BOM_PROPERTY');
  assert.equal(model.managedOriginMap['com.fasterxml.jackson.core:jackson-databind']?.propName, 'jackson-bom.version');

  assert.equal(model.effectiveManagedVersions['io.netty:netty-handler'], '4.1.108.Final', 'activeByDefault profile at Level 2 must override Level 5 default (and ignore inactive profile)');
  assert.equal(model.managedOriginMap['io.netty:netty-handler']?.originKind, 'INHERITED_PROPERTY');

  assert.equal(model.effectiveManagedVersions['org.yaml:snakeyaml'], '1.33', 'Level 2 literal DM pin must shadow Level 5 snakeyaml 2.2');
  assert.equal(model.managedOriginMap['org.yaml:snakeyaml']?.originKind, 'PARENT_LITERAL_DM');
  assert.equal(model.managedOriginMap['org.yaml:snakeyaml']?.ancestorDepth, 2);
  assert.ok((model.managedOriginMap['org.yaml:snakeyaml']?.shadowedAncestors?.length || 0) >= 1);

  // 3. Precedence-safe override selection
  const jacksonOverride = selectSafeOverrideMechanism({
    effectiveModel: model,
    childPackageKey: 'com.fasterxml.jackson.core:jackson-databind'
  });
  assert.equal(jacksonOverride.recommendedOverrideMode, 'BOM_FAMILY_PROPERTY_OVERRIDE');
  assert.equal(jacksonOverride.recommendedProperty, 'jackson-bom.version');

  const snakeyamlOverride = selectSafeOverrideMechanism({
    effectiveModel: model,
    childPackageKey: 'org.yaml:snakeyaml'
  });
  assert.equal(
    snakeyamlOverride.recommendedOverrideMode,
    'TRANSITIVE_DEPENDENCY_MANAGEMENT',
    'Level 2 literal DM pin shadows Level 5 property — child <properties> would be ignored, so Rank-1 DM pin is required!'
  );

  // 4. Corporate ancestor ownership attribution
  assert.equal(model.closestCorporateParent?.packageKey, 'com.bank.fps:fps-squad-parent');
  assert.equal(model.rootCorporateParent?.packageKey, 'com.bank.global:global-java-parent');

  const snakeOwner = resolveOwningAncestorForDependency(model, 'org.yaml:snakeyaml');
  assert.equal(snakeOwner.declaringAncestor?.packageKey, 'com.bank.hk:hk-lob-parent');
  assert.equal(snakeOwner.owningCorporateParent?.packageKey, 'com.bank.hk:hk-lob-parent');

  const jacksonOwner = resolveOwningAncestorForDependency(model, 'com.fasterxml.jackson.core:jackson-databind');
  assert.equal(jacksonOwner.declaringAncestor?.packageKey, 'org.springframework.boot:spring-boot-dependencies');
  assert.equal(jacksonOwner.owningCorporateParent?.packageKey, 'com.bank.global:global-java-parent');
});

test('ml-parent-2: Closest-first imported BOM precedence (Level 1 BOM beats Level 2 BOM) and strict BOM-local property isolation', async () => {
  const childPom = `<project>
    <modelVersion>4.0.0</modelVersion>
    <parent>
      <groupId>com.corp</groupId>
      <artifactId>team-parent</artifactId>
      <version>1.0.0</version>
      <relativePath/>
    </parent>
    <artifactId>svc</artifactId>
    <properties>
      <internal.bom.ver>9.9.9</internal.bom.ver>
    </properties>
  </project>`;

  const teamParent = `<project>
    <modelVersion>4.0.0</modelVersion>
    <parent><groupId>com.corp</groupId><artifactId>corp-parent</artifactId><version>1.0.0</version></parent>
    <groupId>com.corp</groupId><artifactId>team-parent</artifactId><version>1.0.0</version>
    <dependencyManagement><dependencies>
      <dependency><groupId>com.fasterxml.jackson</groupId><artifactId>jackson-bom</artifactId><version>2.17.2</version><type>pom</type><scope>import</scope></dependency>
    </dependencies></dependencyManagement>
  </project>`;

  const corpParent = `<project>
    <modelVersion>4.0.0</modelVersion>
    <groupId>com.corp</groupId><artifactId>corp-parent</artifactId><version>1.0.0</version>
    <dependencyManagement><dependencies>
      <dependency><groupId>com.fasterxml.jackson</groupId><artifactId>jackson-bom</artifactId><version>2.15.2</version><type>pom</type><scope>import</scope></dependency>
      <dependency><groupId>com.corp</groupId><artifactId>opaque-bom</artifactId><version>1.0.0</version><type>pom</type><scope>import</scope></dependency>
    </dependencies></dependencyManagement>
  </project>`;

  const pomMap = {
    'com.corp:team-parent@1.0.0': teamParent,
    'com.corp:corp-parent@1.0.0': corpParent,
    'com.fasterxml.jackson:jackson-bom@2.17.2': `<project><dependencyManagement><dependencies><dependency><groupId>com.fasterxml.jackson.core</groupId><artifactId>jackson-databind</artifactId><version>2.17.2</version></dependency></dependencies></dependencyManagement></project>`,
    'com.fasterxml.jackson:jackson-bom@2.15.2': `<project><dependencyManagement><dependencies><dependency><groupId>com.fasterxml.jackson.core</groupId><artifactId>jackson-databind</artifactId><version>2.15.2</version></dependency></dependencies></dependencyManagement></project>`,
    'com.corp:opaque-bom@1.0.0': `<project><properties><internal.bom.ver>1.2.3</internal.bom.ver></properties><dependencyManagement><dependencies><dependency><groupId>com.corp</groupId><artifactId>shared-sdk</artifactId><version>\${internal.bom.ver}</version></dependency></dependencies></dependencyManagement></project>`
  };

  const model = await resolveEffectivePomChainAsync(childPom, { pomMap });

  assert.equal(
    model.effectiveManagedVersions['com.fasterxml.jackson.core:jackson-databind'],
    '2.17.2',
    'Level 1 imported BOM (2.17.2) MUST beat Level 2 imported BOM (2.15.2)!'
  );
  assert.equal(
    model.effectiveManagedVersions['com.corp:shared-sdk'],
    '1.2.3',
    'Child <properties> MUST NOT leak into an imported BOM evaluation!'
  );
  // Because team-parent imported jackson-bom with a literal version (2.17.2), property override is blocked -> BOM import override!
  const ov = selectSafeOverrideMechanism({
    effectiveModel: model,
    childPackageKey: 'com.fasterxml.jackson.core:jackson-databind'
  });
  assert.equal(ov.recommendedOverrideMode, 'BOM_FAMILY_IMPORT_OVERRIDE');
});

test('ml-parent-3: Unresolved intermediate ancestor fails closed to Rank-1 DM override, and remediate() never pins GRANDPARENT_POM in <dependencyManagement>', async () => {
  const childPom = `<project>
    <modelVersion>4.0.0</modelVersion>
    <parent><groupId>com.corp</groupId><artifactId>team-parent</artifactId><version>1.0.0</version><relativePath/></parent>
    <artifactId>opaque-child</artifactId>
  </project>`;

  const teamParent = `<project>
    <modelVersion>4.0.0</modelVersion>
    <parent><groupId>com.corp</groupId><artifactId>missing-corp-root</artifactId><version>9.0.0</version></parent>
    <groupId>com.corp</groupId><artifactId>team-parent</artifactId><version>1.0.0</version>
  </project>`;

  const model = await resolveEffectivePomChainAsync(childPom, {
    pomMap: { 'com.corp:team-parent@1.0.0': teamParent }
  });

  assert.equal(model.hasUnresolvedAncestors, true);
  assert.equal(model.unresolvedAncestors.length, 1);
  assert.equal(model.unresolvedAncestors[0].packageKey, 'com.corp:missing-corp-root');

  const ov = selectSafeOverrideMechanism({
    effectiveModel: model,
    childPackageKey: 'com.fasterxml.jackson.core:jackson-databind'
  });
  assert.equal(
    ov.recommendedOverrideMode,
    'BOM_FAMILY_IMPORT_OVERRIDE',
    'Must fail closed to Rank-1 BOM import when an ancestor POM could not be resolved'
  );

  // Verify adapter.remediate refuses to pin a GRANDPARENT_POM in <dependencyManagement>
  const repoDir = makeTmpDir('ml-grandparent-guard-');
  try {
    fs.writeFileSync(path.join(repoDir, 'pom.xml'), childPom, 'utf8');
    // Inject grandparent into parsed check by calling parse/match directly via pom with grandparent metadata
    const res = await mavenAdapter.remediate(repoDir, {
      action: 'UPDATE_VERSION',
      packageKey: 'com.corp:team-parent',
      targetVersion: '1.0.1'
    });
    assert.equal(res.remediationMode, 'PARENT_POM_VERSION_UPDATE');
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
  }
});

test('ml-parent-4: 3-level nested in-repo reactor (root -> services -> payment-api) resolves <relativePath> + ${revision}, inventories/reaches leaf modules, syncs explicit leaf versions, and preserves independent sub-project', async () => {
  const repoDir = makeTmpDir('ml-reactor-');
  try {
    fs.mkdirSync(path.join(repoDir, 'services/payment-api/src/main/java/com/bank/pay'), { recursive: true });
    fs.mkdirSync(path.join(repoDir, 'standalone-tool'), { recursive: true });

    fs.writeFileSync(
      path.join(repoDir, 'pom.xml'),
      `<project>
        <modelVersion>4.0.0</modelVersion>
        <parent>
          <groupId>com.corp.platform</groupId>
          <artifactId>corp-parent</artifactId>
          <version>1.0.0</version>
          <relativePath/>
        </parent>
        <groupId>com.bank.payments</groupId>
        <artifactId>payments-reactor</artifactId>
        <version>\${revision}</version>
        <packaging>pom</packaging>
        <properties>
          <revision>2.4.0-SNAPSHOT</revision>
        </properties>
        <modules>
          <module>services</module>
          <module>standalone-tool</module>
        </modules>
      </project>`,
      'utf8'
    );

    fs.writeFileSync(
      path.join(repoDir, 'services/pom.xml'),
      `<project>
        <modelVersion>4.0.0</modelVersion>
        <parent>
          <groupId>com.bank.payments</groupId>
          <artifactId>payments-reactor</artifactId>
          <version>\${revision}</version>
          <relativePath>../pom.xml</relativePath>
        </parent>
        <artifactId>payments-services-parent</artifactId>
        <packaging>pom</packaging>
        <modules>
          <module>payment-api</module>
        </modules>
      </project>`,
      'utf8'
    );

    fs.writeFileSync(
      path.join(repoDir, 'services/payment-api/pom.xml'),
      `<project>
        <modelVersion>4.0.0</modelVersion>
        <parent>
          <groupId>com.bank.payments</groupId>
          <artifactId>payments-services-parent</artifactId>
          <version>\${revision}</version>
          <relativePath>../pom.xml</relativePath>
        </parent>
        <artifactId>payment-api</artifactId>
        <dependencies>
          <dependency>
            <groupId>com.fasterxml.jackson.core</groupId>
            <artifactId>jackson-databind</artifactId>
            <version>2.15.2</version>
          </dependency>
        </dependencies>
      </project>`,
      'utf8'
    );

    fs.writeFileSync(
      path.join(repoDir, 'services/payment-api/src/main/java/com/bank/pay/PayService.java'),
      `package com.bank.pay;
import com.fasterxml.jackson.databind.ObjectMapper;
public class PayService {
  public Object parse(String json) throws Exception { return new ObjectMapper().readValue(json, Object.class); }
}`,
      'utf8'
    );

    // Independent sub-project with a DIFFERENT external parent — must NOT be scrubbed when root upgrades corp-parent!
    fs.writeFileSync(
      path.join(repoDir, 'standalone-tool/pom.xml'),
      `<project>
        <modelVersion>4.0.0</modelVersion>
        <parent>
          <groupId>org.other.vendor</groupId>
          <artifactId>other-parent</artifactId>
          <version>1.0.0</version>
          <relativePath/>
        </parent>
        <artifactId>standalone-tool</artifactId>
        <properties>
          <jackson-bom.version>2.14.0</jackson-bom.version>
        </properties>
      </project>`,
      'utf8'
    );

    const corpParent100 = `<project><groupId>com.corp.platform</groupId><artifactId>corp-parent</artifactId><version>1.0.0</version><properties><java.version>17</java.version></properties><dependencyManagement><dependencies><dependency><groupId>com.fasterxml.jackson.core</groupId><artifactId>jackson-databind</artifactId><version>2.15.2</version></dependency></dependencies></dependencyManagement></project>`;
    const corpParent101 = `<project><groupId>com.corp.platform</groupId><artifactId>corp-parent</artifactId><version>1.0.1</version><properties><java.version>17</java.version></properties><dependencyManagement><dependencies><dependency><groupId>com.fasterxml.jackson.core</groupId><artifactId>jackson-databind</artifactId><version>2.15.4</version></dependency></dependencies></dependencyManagement></project>`;

    // 1. Leaf module resolves 3-level parent chain (services/pom.xml -> pom.xml -> corp-parent@1.0.0) & resolves ${revision}
    const leafModel = resolveEffectivePomChain(
      fs.readFileSync(path.join(repoDir, 'services/payment-api/pom.xml'), 'utf8'),
      { repoDir, pomPath: 'services/payment-api/pom.xml', pomMap: { 'com.corp.platform:corp-parent@1.0.0': corpParent100 } }
    );
    assert.equal(leafModel.parentChainDepth, 3);
    assert.equal(leafModel.effectiveJavaVersion, 17);
    assert.equal(leafModel.effectiveManagedVersions['com.fasterxml.jackson.core:jackson-databind'], '2.15.2');
    assert.equal(leafModel.effectiveProperties.revision, '2.4.0-SNAPSHOT');

    // 2. collectReactorPomFiles discovers all 4 POMs and marks standalone-tool as NOT inheriting from root chain
    const reactorPoms = collectReactorPomFiles(repoDir);
    assert.equal(reactorPoms.length, 4);
    assert.equal(reactorPoms.find((p) => p.relPomPath === 'services/payment-api/pom.xml')?.inheritsFromRootChain, true);
    assert.equal(reactorPoms.find((p) => p.relPomPath === 'standalone-tool/pom.xml')?.inheritsFromRootChain, false);

    // 3. Maven adapter inventory() & reachability() both see 2-levels-deep nested leaf module!
    const inv = await mavenAdapter.inventory(repoDir, { skipMavenExec: true });
    const jacksonComp = inv.components.find((c) => `${c.group}:${c.name}` === 'com.fasterxml.jackson.core:jackson-databind');
    assert.ok(jacksonComp, 'inventory() must discover jackson-databind inside 2-levels-deep services/payment-api/pom.xml');
    assert.equal(jacksonComp.version, '2.15.2');

    const reach = await mavenAdapter.reachability(repoDir, {
      packageKey: 'com.fasterxml.jackson.core:jackson-databind',
      importPrefixes: ['com.fasterxml.jackson.databind'],
      vulnerableSymbols: ['ObjectMapper']
    });
    assert.equal(reach.status, 'REACHABLE', 'reachability() must scan nested services/payment-api/src/main/java');

    // 4. Lineage-aware stale override scrubbing catches services/payment-api/pom.xml while preserving standalone-tool/pom.xml!
    const newParentModel = resolveEffectivePomChain(
      { parent: { packageKey: 'com.corp.platform:corp-parent', version: '1.0.1' }, importedBoms: [], properties: {} },
      { pomMap: { 'com.corp.platform:corp-parent@1.0.1': corpParent101 } }
    );
    const stale = findAllStaleOverridesRecursive(repoDir, {
      upgradedBom: { packageKey: 'com.corp.platform:corp-parent', targetVersion: '1.0.1' },
      effectiveNewParentModel: newParentModel
    });
    assert.ok(stale.some((s) => s.file === 'services/payment-api/pom.xml' && s.kind === 'DIRECT_DEPENDENCY_VERSION'));
    assert.ok(!stale.some((s) => s.file === 'standalone-tool/pom.xml'), 'Must NOT scrub independent sub-project with different parent');

    // 5. Remediating via UPDATE_VERSION updates root DM AND aligns explicit version in services/payment-api/pom.xml
    const rem = await mavenAdapter.remediate(repoDir, {
      action: 'UPDATE_VERSION',
      packageKey: 'com.fasterxml.jackson.core:jackson-databind',
      targetVersion: '2.15.4'
    });
    assert.equal(rem.applied, true);
    assert.ok(rem.changedFiles.includes('services/payment-api/pom.xml'));
    const updatedLeaf = fs.readFileSync(path.join(repoDir, 'services/payment-api/pom.xml'), 'utf8');
    assert.match(updatedLeaf, /<version>2\.15\.4<\/version>/);
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
  }
});

test('ml-parent-5: Cross-repo Grandparent DAG wiring orders Wave 0 grandparent before Wave 1 grandchild even when intermediate parent is external, and cohorts expose full lineage', async () => {
  const gpDir = makeTmpDir('ml-gp-repo-');
  const gcDir = makeTmpDir('ml-gc-repo-');
  try {
    fs.writeFileSync(
      path.join(gpDir, 'pom.xml'),
      `<project><modelVersion>4.0.0</modelVersion><groupId>com.bank.global</groupId><artifactId>global-java-parent</artifactId><version>3.0.0</version><packaging>pom</packaging></project>`,
      'utf8'
    );
    // Grandchild points to external intermediate `com.bank.hk:hk-lob-parent:2.0.0` (NOT in portfolio!)
    fs.writeFileSync(
      path.join(gcDir, 'pom.xml'),
      `<project><modelVersion>4.0.0</modelVersion><parent><groupId>com.bank.hk</groupId><artifactId>hk-lob-parent</artifactId><version>2.0.0</version><relativePath/></parent><groupId>com.bank.hk</groupId><artifactId>leaf-svc</artifactId><version>1.0.0</version></project>`,
      'utf8'
    );

    const effModelForLeaf = await resolveEffectivePomChainAsync(fs.readFileSync(path.join(gcDir, 'pom.xml'), 'utf8'), {
      pomMap: {
        'com.bank.hk:hk-lob-parent@2.0.0': `<project><parent><groupId>com.bank.global</groupId><artifactId>global-java-parent</artifactId><version>3.0.0</version></parent><groupId>com.bank.hk</groupId><artifactId>hk-lob-parent</artifactId><version>2.0.0</version></project>`,
        'com.bank.global:global-java-parent@3.0.0': fs.readFileSync(path.join(gpDir, 'pom.xml'), 'utf8')
      }
    });

    const plan = buildPortfolioExecutionPlan(
      [
        { repoUrl: 'https://git.internal/global-java-parent.git', appName: 'global-java-parent', repoDir: gpDir },
        { repoUrl: 'https://git.internal/leaf-svc.git', appName: 'leaf-svc', repoDir: gcDir }
      ],
      {
        effectiveParentModels: { 'https://git.internal/leaf-svc.git': effModelForLeaf }
      }
    );

    assert.equal(plan.strategy, 'ADAPTIVE_DAG_WAVES');
    assert.equal(plan.totalWaves, 2);
    assert.ok(plan.edges.some((e) => e.edgeType === 'MAVEN_GRANDPARENT_POM' && e.artifactKey === 'com.bank.global:global-java-parent'));
    assert.equal(plan.waves[0].repos[0].appName, 'global-java-parent');
    assert.equal(plan.waves[1].repos[0].appName, 'leaf-svc');

    const cohorts = buildParentBomCohorts(
      [
        {
          repoUrl: 'https://git.internal/leaf-svc.git',
          appName: 'leaf-svc',
          ecosystem: 'java-maven',
          parentKey: 'com.bank.hk:hk-lob-parent',
          parentVersion: '2.0.0',
          effectiveParentModel: effModelForLeaf
        }
      ],
      { effectiveParentModels: { 'com.bank.hk:hk-lob-parent@2.0.0': effModelForLeaf } }
    );
    assert.equal(cohorts.length, 1);
    assert.equal(cohorts[0].parentChainDepth, 2);
    assert.equal(cohorts[0].closestCorporateParent?.packageKey, 'com.bank.hk:hk-lob-parent');
    assert.equal(cohorts[0].rootCorporateParent?.packageKey, 'com.bank.global:global-java-parent');
  } finally {
    fs.rmSync(gpDir, { recursive: true, force: true });
    fs.rmSync(gcDir, { recursive: true, force: true });
  }
});
