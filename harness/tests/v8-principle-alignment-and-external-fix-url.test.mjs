import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';

import {
  buildExternalPackageUrl,
  clearFleetPomCache,
  fetchMavenPomFromRegistries,
  queryExternalPublicRegistryFix,
  reconcileFixWithNexus
} from '../lib/nexus-registry.mjs';
import {
  discoverUpgradedParentCandidate,
  resolveEffectivePomChain
} from '../lib/maven-bom-resolver.mjs';
import * as mavenAdapter from '../../adapters/java-maven/adapter.mjs';
import { validateRecoveryHypothesis } from '../lib/build-failure-recovery.mjs';
import { executeFossTool } from '../lib/tool-dispatcher.mjs';
import { getStateDir, initSession, loadState, PHASES, registerCve, TRACKS, transitionPhase } from '../lib/state-machine.mjs';
import { exportRepoCveBreakdownExcel } from '../lib/excel-exporter.mjs';
import { writeEvidenceBundle } from '../lib/evidence-bundler.mjs';
import { buildTieredPrPackagesForRepo } from '../lib/tiered-pr-packager.mjs';
import { defaultAppWorker } from '../lib/portfolio-orchestrator.mjs';
import { runDailyCyberOrgScan } from '../lib/cyber-core.mjs';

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

test('align-1: fetchMavenPomFromRegistries succeeds without withSingleFlight crash + disk caches; discoverUpgradedParentCandidate enforces eol.safe & 72h cooldown', async () => {
  clearFleetPomCache();
  const diskCacheDir = makeTmpDir('foss-pom-cache-');
  let httpCalls = 0;
  const mockPom = `<project>
    <modelVersion>4.0.0</modelVersion>
    <groupId>com.bank.platform</groupId>
    <artifactId>bank-parent</artifactId>
    <version>2.1.0</version>
  </project>`;

  const mockFetch = async (url) => {
    httpCalls++;
    assert.ok(String(url).includes('/com/bank/platform/bank-parent/2.1.0/bank-parent-2.1.0.pom'));
    return {
      ok: true,
      status: 200,
      text: async () => mockPom
    };
  };

  // First live fetch must succeed (no `cacheMap.has is not a function` crash!)
  const first = await fetchMavenPomFromRegistries('com.bank.platform:bank-parent', '2.1.0', {
    nexusUrls: ['https://nexus.internal/repository/maven-public'],
    diskCacheDir,
    fetchImpl: mockFetch
  });
  assert.equal(first.found, true);
  assert.equal(first.source, 'nexus-pom-http');
  assert.equal(httpCalls, 1);

  // Clear in-memory cache and re-fetch -> must hit TTL disk cache cleanly!
  clearFleetPomCache();
  const second = await fetchMavenPomFromRegistries('com.bank.platform:bank-parent', '2.1.0', {
    nexusUrls: ['https://nexus.internal/repository/maven-public'],
    diskCacheDir,
    fetchImpl: mockFetch
  });
  assert.equal(second.found, true);
  assert.equal(httpCalls, 1, 'Disk cache hit must avoid a second HTTP call');

  // discoverUpgradedParentCandidate must reject imminent-EOL parents (`eol.safe === false`) AND <72h cooldown releases
  const nowIso = '2026-12-23T12:00:00Z';
  const freshIso = '2026-12-23T06:00:00Z'; // 6h old -> violates 72h cooldown!
  const matureIso = '2026-12-01T00:00:00Z'; // 22d old -> safe!
  const eolCatalog = {
    packages: {
      'com.bank.platform:bank-parent': {
        lines: {
          '2.1': { eolDate: '2027-01-15', status: 'supported' }, // < 90 days from 2026-12-23 -> imminent EOL!
          '2.2': { eolDate: '2028-12-31', status: 'supported' }  // safe!
        }
      }
    }
  };
  const pomMap = {
    'com.bank.platform:bank-parent@2.1.5': `<project><groupId>com.bank.platform</groupId><artifactId>bank-parent</artifactId><version>2.1.5</version><dependencyManagement><dependencies><dependency><groupId>org.apache.commons</groupId><artifactId>commons-text</artifactId><version>1.10.0</version></dependency></dependencies></dependencyManagement></project>`,
    'com.bank.platform:bank-parent@2.2.1': `<project><groupId>com.bank.platform</groupId><artifactId>bank-parent</artifactId><version>2.2.1</version><dependencyManagement><dependencies><dependency><groupId>org.apache.commons</groupId><artifactId>commons-text</artifactId><version>1.10.0</version></dependency></dependencies></dependencyManagement></project>`,
    'com.bank.platform:bank-parent@2.2.2': `<project><groupId>com.bank.platform</groupId><artifactId>bank-parent</artifactId><version>2.2.2</version><dependencyManagement><dependencies><dependency><groupId>org.apache.commons</groupId><artifactId>commons-text</artifactId><version>1.10.0</version></dependency></dependencies></dependencyManagement></project>`
  };

  const discovered = await discoverUpgradedParentCandidate({
    parentArtifact: { packageKey: 'com.bank.platform:bank-parent', version: '2.1.0' },
    childFindings: [{ cveId: 'CVE-2022-42889', packageKey: 'org.apache.commons:commons-text', minFixedVersion: '1.10.0' }],
    nexusVersionMap: {
      'com.bank.platform:bank-parent': {
        availableVersions: ['2.1.0', '2.1.5', '2.2.1', '2.2.2'],
        versionTimestamps: {
          '2.1.5': matureIso,
          '2.2.1': matureIso,
          '2.2.2': freshIso
        }
      }
    },
    pomMap,
    eolCatalog,
    minEolMonths: 3,
    enforceCooldown: true,
    referenceDate: nowIso
  });

  assert.equal(discovered.found, true);
  assert.equal(
    discovered.candidate?.targetVersion,
    '2.2.1',
    'Must reject imminent-EOL 2.1.5 and <72h fresh 2.2.2, selecting mature EOL-safe 2.2.1'
  );
  assert.ok((discovered.rejectedVersions || []).some((r) => r.version === '2.1.5' && r.reason === 'imminent-eol'));
  assert.ok((discovered.rejectedVersions || []).some((r) => r.version === '2.2.2' && r.reason.startsWith('cooldown')));
});

test('align-2: maven adapter blocks GRANDPARENT_POM removal/pinning via effectiveParentModel & syncs descendant submodule versions', async () => {
  const repoDir = makeTmpDir('foss-align-maven-');
  const rootPom = `<project>
  <modelVersion>4.0.0</modelVersion>
  <parent>
    <groupId>com.bank.lob</groupId>
    <artifactId>lob-parent</artifactId>
    <version>1.0.0</version>
    <relativePath/>
  </parent>
  <artifactId>demo-reactor</artifactId>
  <packaging>pom</packaging>
  <modules><module>sub-api</module></modules>
</project>`;
  const subPom = `<project>
  <modelVersion>4.0.0</modelVersion>
  <parent>
    <groupId>com.bank.lob</groupId>
    <artifactId>demo-reactor</artifactId>
    <version>1.0.0</version>
  </parent>
  <artifactId>sub-api</artifactId>
  <dependencies>
    <dependency>
      <groupId>org.apache.commons</groupId>
      <artifactId>commons-text</artifactId>
      <version>1.9</version>
    </dependency>
  </dependencies>
</project>`;
  fs.writeFileSync(path.join(repoDir, 'pom.xml'), rootPom, 'utf8');
  fs.mkdirSync(path.join(repoDir, 'sub-api'), { recursive: true });
  fs.writeFileSync(path.join(repoDir, 'sub-api', 'pom.xml'), subPom, 'utf8');

  const pomMap = {
    'com.bank.lob:lob-parent@1.0.0': `<project><modelVersion>4.0.0</modelVersion><parent><groupId>com.bank.global</groupId><artifactId>corp-grandparent</artifactId><version>4.0.0</version></parent><artifactId>lob-parent</artifactId></project>`,
    'com.bank.global:corp-grandparent@4.0.0': `<project><modelVersion>4.0.0</modelVersion><groupId>com.bank.global</groupId><artifactId>corp-grandparent</artifactId><version>4.0.0</version></project>`
  };
  const effectiveParentModel = resolveEffectivePomChain(rootPom, { repoDir, pomMap });

  // Attempt to "UPDATE_VERSION" on the grandparent POM directly -> MUST be blocked with GRANDPARENT_POM_UPGRADE_VIA_PARENT!
  const gpAttempt = await mavenAdapter.remediate(repoDir, {
    action: 'UPDATE_VERSION',
    packageKey: 'com.bank.global:corp-grandparent',
    targetVersion: '4.1.0',
    effectiveParentModel
  });
  assert.equal(gpAttempt.applied, false);
  assert.equal(gpAttempt.remediationMode, 'GRANDPARENT_POM_UPGRADE_VIA_PARENT');
  assert.ok(!fs.readFileSync(path.join(repoDir, 'pom.xml'), 'utf8').includes('<artifactId>corp-grandparent</artifactId>'));

  // Apply transitive DM bump for commons-text -> must ALSO sync explicit `<version>1.9</version>` in `sub-api/pom.xml`!
  const dmRes = await mavenAdapter.remediate(repoDir, {
    action: 'UPDATE_VERSION',
    packageKey: 'org.apache.commons:commons-text',
    targetVersion: '1.12.0',
    effectiveParentModel
  });
  assert.equal(dmRes.applied, true);
  const updatedSubPom = fs.readFileSync(path.join(repoDir, 'sub-api', 'pom.xml'), 'utf8');
  assert.ok(updatedSubPom.includes('<version>1.12.0</version>'), 'Explicit version in descendant submodule must be synced');
  assert.ok(!updatedSubPom.includes('<version>1.9</version>'));
});

test('align-3: guardrail bypass closures in build-failure-recovery and tool-dispatcher (STOP_AND_ESCALATE fileEdits, GR-004, codemod bypass, verify-all hardBlockedDiffs, scaffold backdoor, compact state, approve-plan)', async () => {
  // 1. validateRecoveryHypothesis blocks fileEdits on STOP_AND_ESCALATE
  const fakePacket = {
    cveId: 'CVE-2022-1471',
    packageKey: 'org.yaml:snakeyaml',
    installedVersion: '1.33',
    verifiedNexusCandidates: {}
  };
  const blockedStopEdit = validateRecoveryHypothesis({
    hypothesis: {
      action: 'STOP_AND_ESCALATE',
      reason: 'sneaky edit',
      fileEdits: [{ file: 'src/App.java', oldText: 'a', newText: 'b' }]
    },
    packet: fakePacket
  });
  assert.equal(blockedStopEdit.valid, false);
  assert.ok(blockedStopEdit.violations.some((v) => v.includes('SURGICAL_CALLSITE_FIX')));

  // 2. Setup a minimal temp repo with initialized session for tool-dispatcher checks
  const repoDir = makeTmpDir('foss-align-td-');
  fs.writeFileSync(
    path.join(repoDir, 'package.json'),
    JSON.stringify({ name: 'align-td', version: '1.0.0', dependencies: { axios: '1.5.1' }, scripts: { test: 'node -e "process.exit(0)"' } }),
    'utf8'
  );
  fs.mkdirSync(path.join(repoDir, 'src'), { recursive: true });
  fs.writeFileSync(path.join(repoDir, 'src', 'client.js'), 'const axios = require("axios"); module.exports = () => axios.get("/ok");\n', 'utf8');
  initSession(repoDir, { ecosystem: 'node-npm' });
  registerCve(repoDir, {
    cveId: 'CVE-2023-45857',
    packageKey: 'axios',
    installedVersion: '1.5.1',
    targetVersion: '1.7.9',
    track: TRACKS.NO_FIX_REMEDIATION_PLAN
  });
  transitionPhase(repoDir, 'CVE-2023-45857', PHASES.TRIAGED);
  transitionPhase(repoDir, 'CVE-2023-45857', PHASES.PROPOSAL_READY);

  // 2a. Compact state pointer returns real activeCveId and sealedFilesCount
  const compactStatus = await executeFossTool('foss_state', { action: 'status', targetDir: repoDir, compact: true });
  assert.equal(compactStatus.activeCveId, 'CVE-2023-45857');
  assert.equal(typeof compactStatus.sealedFilesCount, 'number');

  // 2b. approve-plan requires explicit approver or note
  await assert.rejects(
    () =>
      executeFossTool('foss_state', {
        action: 'approve-plan',
        targetDir: repoDir,
        cveId: 'CVE-2023-45857'
      }),
    /GR-008 BLOCKED/
  );

  const okApprove = await executeFossTool('foss_state', {
    action: 'approve-plan',
    targetDir: repoDir,
    cveId: 'CVE-2023-45857',
    approver: 'appsec-lead@bank.internal'
  });
  assert.equal(okApprove.humanApprovedPlan, true);
  assert.equal(loadState(repoDir).cves['CVE-2023-45857'].humanApprovedBy, 'appsec-lead@bank.internal');

  // 2c. foss_test_gen(action: 'scaffold') blocks even if caller passes allowLegacyScaffold: true!
  const blockedScaffold = await executeFossTool('foss_test_gen', {
    action: 'scaffold',
    targetDir: repoDir,
    cveId: 'CVE-2023-45857',
    allowLegacyScaffold: true
  });
  assert.equal(blockedScaffold.blockedStaticTemplate, true);
  assert.equal(blockedScaffold.writtenFiles.length, 0);
  assert.ok(blockedScaffold.reason.includes('GR-010v2'));

  // 2d. apply-recovery-hypothesis blocks GR-004 `.env` edit even on SURGICAL_CALLSITE_FIX
  const bfpDir = path.join(getStateDir(repoDir), 'evidence');
  fs.mkdirSync(bfpDir, { recursive: true });
  fs.writeFileSync(
    path.join(bfpDir, 'BUILD_FAILURE_PACKET.json'),
    JSON.stringify({ cveId: 'CVE-2023-45857', packageKey: 'axios', installedVersion: '1.5.1', verifiedCandidateMenu: {} }),
    'utf8'
  );
  const blockedEnvEdit = await executeFossTool('foss_audit', {
    action: 'apply-recovery-hypothesis',
    targetDir: repoDir,
    payloadJson: JSON.stringify({
      hypothesis: {
        action: 'SURGICAL_CALLSITE_FIX',
        rationale: 'test',
        fileEdits: [{ path: '.env', target: 'A', replacement: 'B' }]
      }
    })
  });
  assert.equal(blockedEnvEdit.applied, false);
  assert.ok(
    (blockedEnvEdit.violations || []).some((v) => v.includes('GR-004')) ||
      String(blockedEnvEdit.reason || '').includes('GR-004')
  );

  // 2e. codemod ignores untrusted bypassBaselineCheck: true when sealed baseline is absent
  const blockedCodemod = await executeFossTool('foss_audit', {
    action: 'codemod',
    targetDir: repoDir,
    cveId: 'CVE-2023-45857',
    payloadJson: JSON.stringify({
      packageKey: 'org.yaml:snakeyaml',
      fromVersion: '1.33',
      toVersion: '2.2',
      bypassBaselineCheck: true
    })
  });
  assert.equal(blockedCodemod.blocked, true);
  assert.equal(blockedCodemod.rule, 'GR-001');

  // 2f. verify-all reads `triage.hardBlockedDiffs` properly and fails on financial precision / status drift!
  const gmDir = path.join(getStateDir(repoDir), 'golden-master');
  fs.mkdirSync(gmDir, { recursive: true });
  fs.writeFileSync(
    path.join(gmDir, 'baseline.json'),
    JSON.stringify({ records: [{ id: 'tx-1', status: 200, body: { amount: '100.00' } }] }),
    'utf8'
  );
  fs.writeFileSync(
    path.join(gmDir, 'candidate.json'),
    JSON.stringify({ records: [{ id: 'tx-1', status: 500, body: { amount: '99.99' } }] }),
    'utf8'
  );
  const verifyAllRes = await executeFossTool('foss_audit', {
    action: 'verify-all',
    targetDir: repoDir,
    cveId: 'CVE-2023-45857',
    payloadJson: JSON.stringify({ checkGoldenMaster: true, runVerifyBuild: false })
  });
  assert.ok(verifyAllRes.goldenMaster.hardBlockedCount > 0, 'Must detect hard-blocked diffs from triage.hardBlockedDiffs');
  assert.equal(verifyAllRes.allOraclesPassed, false);
});

test('align-4: External fix version + URL lookup runs ONLY when no internal fix exists, and is strictly RECORD-ONLY (NEVER applied to manifests/code)', async () => {
  // 1. Canonical URL builder across ecosystems
  assert.equal(
    buildExternalPackageUrl('java-maven', 'org.apache.commons:commons-text', '1.12.0'),
    'https://central.sonatype.com/artifact/org.apache.commons/commons-text/1.12.0'
  );
  assert.equal(
    buildExternalPackageUrl('node-npm', 'axios', '1.7.9'),
    'https://www.npmjs.com/package/axios/v/1.7.9'
  );
  assert.equal(
    buildExternalPackageUrl('python-pip', 'requests', '2.32.3'),
    'https://pypi.org/project/requests/2.32.3/'
  );

  // 1b. When internal Nexus ALREADY HAS a non-quarantined fix -> externalFixVersion/externalFixUrl MUST be null (no external lookup!)
  const recInternalFound = reconcileFixWithNexus({
    ecosystem: 'java-maven',
    packageKey: 'org.apache.commons:commons-text',
    installedVersion: '1.9',
    reliableFixedVersions: ['1.10.0', '1.12.0'],
    advisoryReferences: ['https://nvd.nist.gov/vuln/detail/CVE-2022-42889'],
    nexusInfo: {
      queried: true,
      availableVersions: ['1.9', '1.10.0'],
      quarantinedVersions: ['1.12.0']
    },
    referenceDate: '2026-12-23'
  });
  assert.equal(recInternalFound.selectedVersion, '1.10.0');
  assert.equal(recInternalFound.externalFixVersion, null, 'Must NOT populate externalFixVersion when internal Nexus fix exists');
  assert.equal(recInternalFound.externalFixUrl, null, 'Must NOT populate externalFixUrl when internal Nexus fix exists');
  assert.equal(recInternalFound.externalFixRecordOnly, false);

  // 2. reconcileFixWithNexus when internal Nexus has NO non-quarantined fix -> RELIABLE_FIX_MISSING_IN_NEXUS + RECORD-ONLY externalFixVersion + externalFixUrl!
  const rec = reconcileFixWithNexus({
    ecosystem: 'java-maven',
    packageKey: 'org.apache.commons:commons-text',
    installedVersion: '1.9',
    reliableFixedVersions: ['1.10.0', '1.12.0'],
    advisoryReferences: ['https://nvd.nist.gov/vuln/detail/CVE-2022-42889'],
    nexusInfo: {
      queried: true,
      availableVersions: ['1.8', '1.9'],
      quarantinedVersions: ['1.10.0', '1.12.0']
    },
    referenceDate: '2026-12-23'
  });
  assert.equal(rec.status, 'RELIABLE_FIX_MISSING_IN_NEXUS');
  assert.equal(rec.selectedVersion, null);
  assert.equal(rec.externalFixRecordOnly, true);
  assert.equal(rec.externalFixVersion, '1.12.0');
  assert.equal(rec.externalFixUrl, 'https://central.sonatype.com/artifact/org.apache.commons/commons-text/1.12.0');
  assert.deepEqual(rec.externalAdvisoryUrls, ['https://nvd.nist.gov/vuln/detail/CVE-2022-42889']);

  // 3. queryExternalPublicRegistryFix against mocked Maven Central XML
  const extPub = await queryExternalPublicRegistryFix({
    ecosystem: 'java-maven',
    packageKey: 'org.apache.commons:commons-text',
    installedVersion: '1.9',
    minFixFloor: '1.10.0',
    allowNetwork: true,
    fetchImpl: async () => ({
      ok: true,
      status: 200,
      text: async () =>
        '<metadata><versioning><versions><version>1.9</version><version>1.10.0</version><version>1.13.0</version></versions></versioning></metadata>'
    })
  });
  assert.equal(extPub.queried, true);
  assert.equal(extPub.externalFixVersion, '1.13.0');
  assert.equal(extPub.externalFixUrl, 'https://central.sonatype.com/artifact/org.apache.commons/commons-text/1.13.0');

  // 4. End-to-end persistence in defaultAppWorker -> RECORD-ONLY (pom.xml untouched!), rendered in DEEP_DIVE.md, Tier 3 report & Excel (.xlsx)!
  const repoDir = makeTmpDir('foss-extfix-repo-');
  const wsOutRoot = makeTmpDir('foss-extfix-ws-');
  const originalPom = `<project>
      <modelVersion>4.0.0</modelVersion>
      <groupId>com.bank.demo</groupId>
      <artifactId>extfix-app</artifactId>
      <version>1.0.0</version>
      <dependencies>
        <dependency><groupId>org.apache.commons</groupId><artifactId>commons-text</artifactId><version>1.9</version></dependency>
      </dependencies>
    </project>`;
  fs.writeFileSync(path.join(repoDir, 'pom.xml'), originalPom, 'utf8');
  fs.mkdirSync(path.join(repoDir, 'src', 'main', 'java', 'com', 'bank'), { recursive: true });
  fs.writeFileSync(
    path.join(repoDir, 'src', 'main', 'java', 'com', 'bank', 'Subst.java'),
    `package com.bank;
import org.apache.commons.text.StringSubstitutor;
public class Subst {
  public String render(String input) { return StringSubstitutor.createInterpolator().replace(input); }
}
`,
    'utf8'
  );

  const workerRes = await defaultAppWorker({
    repoUrl: 'https://github.internal/bank/extfix-app.git',
    repoDir,
    appName: 'extfix-app',
    rows: [
      {
        repoUrl: 'https://github.internal/bank/extfix-app.git',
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
        references: ['https://nvd.nist.gov/vuln/detail/CVE-2022-42889']
      }
    },
    nexusVersionMap: {
      'org.apache.commons:commons-text': {
        availableVersions: ['1.9'],
        quarantinedVersions: ['1.10.0', '1.12.0']
      }
    },
    verifyBuild: false,
    applyQuickWins: true,
    emitTieredPrPackages: true,
    workspaceOutputRoot: wsOutRoot,
    compressTieredPackages: false,
    removeOriginalAfterCompress: false
  });

  const cveRec = workerRes.cves.find((c) => c.cveId === 'CVE-2022-42889');
  assert.ok(cveRec, 'CVE record must exist');
  assert.equal(cveRec.targetVersion, null, 'External fix MUST NOT become targetVersion');
  assert.equal(cveRec.track, TRACKS.NO_FIX_REMEDIATION_PLAN, 'External-only fix must stay on Track E (record-only, not auto-applied)');
  assert.equal(cveRec.externalFixRecordOnly, true);
  assert.equal(cveRec.externalFixVersion, '1.12.0');
  assert.equal(cveRec.externalFixUrl, 'https://central.sonatype.com/artifact/org.apache.commons/commons-text/1.12.0');

  // HARD INVARIANT: pom.xml MUST remain completely untouched (NEVER applied with external fix version 1.12.0!)
  const afterPom = fs.readFileSync(path.join(repoDir, 'pom.xml'), 'utf8');
  assert.equal(afterPom, originalPom, 'pom.xml must NOT be modified with an external-only fix version');
  assert.ok(!afterPom.includes('1.12.0'));

  // 5. Internal-fix case: when internal Nexus HAS 1.10.0, external public registry fetch MUST NOT be called,
  //    externalFixVersion/externalFixUrl MUST be null, and internal 1.10.0 IS applied!
  const internalRepoDir = makeTmpDir('foss-intfix-repo-');
  fs.writeFileSync(path.join(internalRepoDir, 'pom.xml'), originalPom, 'utf8');
  fs.mkdirSync(path.join(internalRepoDir, 'src', 'main', 'java', 'com', 'bank'), { recursive: true });
  fs.writeFileSync(
    path.join(internalRepoDir, 'src', 'main', 'java', 'com', 'bank', 'Subst.java'),
    `package com.bank;
import org.apache.commons.text.StringSubstitutor;
public class Subst {
  public String render(String input) { return StringSubstitutor.createInterpolator().replace(input); }
}
`,
    'utf8'
  );
  let externalPublicRegistryCalls = 0;
  const intWorkerRes = await defaultAppWorker({
    repoUrl: 'https://github.internal/bank/intfix-app.git',
    repoDir: internalRepoDir,
    appName: 'intfix-app',
    rows: [
      {
        repoUrl: 'https://github.internal/bank/intfix-app.git',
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
        references: ['https://nvd.nist.gov/vuln/detail/CVE-2022-42889']
      }
    },
    nexusVersionMap: {
      'org.apache.commons:commons-text': {
        availableVersions: ['1.9', '1.10.0'],
        quarantinedVersions: ['1.12.0']
      }
    },
    nexusFetchImpl: async (url) => {
      if (String(url).includes('repo1.maven.org')) externalPublicRegistryCalls++;
      return { ok: false, status: 404, text: async () => '' };
    },
    verifyBuild: false,
    applyQuickWins: true
  });
  const intCveRec = intWorkerRes.cves.find((c) => c.cveId === 'CVE-2022-42889');
  assert.equal(externalPublicRegistryCalls, 0, 'Must NOT query external public registry when internal Nexus fix exists');
  assert.equal(intCveRec.targetVersion, '1.10.0');
  assert.equal(intCveRec.externalFixVersion, null);
  assert.equal(intCveRec.externalFixUrl, null);
  assert.equal(intCveRec.externalFixRecordOnly, false);
  assert.ok(fs.readFileSync(path.join(internalRepoDir, 'pom.xml'), 'utf8').includes('<version>1.10.0</version>'));

  // Verify DEEP_DIVE.md for record-only case contains external version + clickable URL + Record-Only label
  const deepDivePath = path.join(workerRes.repoDir, '.foss-remediator', 'evidence', 'CVE-2022-42889', 'DEEP_DIVE.md');
  assert.ok(fs.existsSync(deepDivePath));
  const deepDiveMd = fs.readFileSync(deepDivePath, 'utf8');
  assert.ok(deepDiveMd.includes('Record-Only — NOT Applied'), 'DEEP_DIVE.md must mark external fix as Record-Only — NOT Applied');
  assert.ok(deepDiveMd.includes('1.12.0'));
  assert.ok(deepDiveMd.includes('https://central.sonatype.com/artifact/org.apache.commons/commons-text/1.12.0'));

  // Principle #13 Zero-Noise Gate: extfix-app had 0 applied patches (external-only record), so
  // /workspace/{repoSlug} MUST NOT be created as noisy PR package (`emitted: false`)!
  assert.equal(workerRes.tieredPrPackage.emitted, false, 'Pure external-only 0-patch repo must NOT create noisy /workspace PR package');
  assert.equal(workerRes.tieredPrPackage.skippedReason, 'NO_TRUE_PATCHES_APPLIED');
  assert.equal(workerRes.tieredPrPackage.workspaceOutputDir, null);

  // When a repo HAS a true applied Tier-1 patch alongside an external-only record finding,
  // Tier 3 report and Excel workbook DO materialize and record External Fix Version + URL as Record-Only!
  const mixedPkg = await buildTieredPrPackagesForRepo({
    repoUrl: 'https://github.internal/bank/extfix-mixed-app.git',
    ecosystem: 'java-maven',
    workspaceOutputRoot: wsOutRoot,
    findings: [
      {
        cveId: 'CVE-2023-35116',
        packageKey: 'com.fasterxml.jackson.core:jackson-databind',
        installedVersion: '2.14.0',
        targetVersion: '2.15.4',
        severity: 'MEDIUM',
        track: TRACKS.MINOR_OR_PATCH_UPGRADE,
        status: 'EVIDENCE_READY',
        cleared: true
      },
      cveRec
    ],
    baseFiles: { 'pom.xml': originalPom },
    tier1Files: { 'pom.xml': `${originalPom}\n<!-- jackson-databind 2.15.4 -->` },
    tier1BuildStatus: 'BUILD_PASSED',
    tier3BuildStatus: 'BUILD_PASSED',
    compress: false,
    removeOriginalAfterCompress: false
  });
  assert.equal(mixedPkg.emitted, true);
  const tier3ReportPath = path.join(
    mixedPkg.workspaceOutputDir,
    'tier-3-track-e-nofix-eol',
    'TIER_3_TRACK_E_NOFIX_EOL_REPORT.md'
  );
  const tier3Report = fs.readFileSync(tier3ReportPath, 'utf8');
  assert.ok(tier3Report.includes('Record-Only — NOT Applied'), 'Tier 3 report must mark external fix as Record-Only — NOT Applied');
  assert.ok(tier3Report.includes('1.12.0'), 'Tier 3 report must record external fix version');
  assert.ok(tier3Report.includes('https://central.sonatype.com/artifact/org.apache.commons/commons-text/1.12.0'), 'Tier 3 report must record external fix URL');

  const xlsxEntries = readZipEntryTexts(mixedPkg.excelPath);
  const allSheetsXml = Object.entries(xlsxEntries)
    .filter(([k]) => k.startsWith('xl/worksheets/'))
    .map(([, v]) => v)
    .join('\n');
  assert.ok(allSheetsXml.includes('External Fix Version'), 'Excel workbook must include External Fix Version column');
  assert.ok(allSheetsXml.includes('External Fix URL'), 'Excel workbook must include External Fix URL column');
  assert.ok(allSheetsXml.includes('https://central.sonatype.com/artifact/org.apache.commons/commons-text/1.12.0'));
});

test('align-5: daily-run FALLBACK_OSV_DEGRADED discovers catalog CVEs + emits EXECUTIVE_CVE_BREAKDOWN.xlsx; testless Node repo never gets fake BUILD_PASSED', async () => {
  const repoDir = makeTmpDir('foss-degraded-node-');
  const dataDir = makeTmpDir('foss-degraded-data-');
  const workRoot = makeTmpDir('foss-degraded-work-');
  // Testless Node.js repo (no test script and no build script) with vulnerable axios 1.5.1!
  fs.writeFileSync(
    path.join(repoDir, 'package.json'),
    JSON.stringify({
      name: 'testless-portal',
      version: '1.0.0',
      dependencies: { axios: '1.5.1' }
    }),
    'utf8'
  );
  fs.mkdirSync(path.join(repoDir, 'src'), { recursive: true });
  fs.writeFileSync(
    path.join(repoDir, 'src', 'api.js'),
    'import axios from "axios"; export function fetchRates() { return axios.get("/rates"); }\n',
    'utf8'
  );

  const res = await runDailyCyberOrgScan({
    apps: [
      {
        applicationId: 'testless-portal',
        appName: 'testless-portal',
        repoUrl: 'https://github.internal/bank/testless-portal.git'
      }
    ],
    repoMap: { 'testless-portal': repoDir },
    dataDir,
    workRoot,
    offline: true,
    verifyBuild: true,
    applyQuickWins: false,
    showProgress: false,
    enableWatchdog: false,
    snapshotDate: '2026-12-23'
  });

  // 1. Degraded offline fallback must discover axios CVE-2023-45857 via catalog instead of returning 0 CVEs!
  const app = res.apps[0];
  assert.ok(app, 'App result must exist');
  assert.ok((app.cves || []).length >= 1, `Expected >=1 catalog CVE in degraded mode, got ${(app.cves || []).length}`);
  assert.ok(app.cves.some((c) => c.cveId === 'CVE-2023-45857'));

  // 2. Testless repo with baselineBlueprintOnly must NEVER claim fake BUILD_PASSED / buildVerified: true!
  assert.notEqual(app.buildStatus, 'BUILD_PASSED', 'Testless repo without real build must never claim BUILD_PASSED');
  assert.equal(app.buildVerified, false);

  // 3. daily-run must auto-emit EXECUTIVE_CVE_BREAKDOWN.xlsx in snapshot and latest!
  assert.ok(res.paths.executiveExcelPath && fs.existsSync(res.paths.executiveExcelPath), 'Snapshot EXECUTIVE_CVE_BREAKDOWN.xlsx must exist');
  assert.ok(res.paths.latestExecutiveExcelPath && fs.existsSync(res.paths.latestExecutiveExcelPath), 'Latest EXECUTIVE_CVE_BREAKDOWN.xlsx must exist');
});
