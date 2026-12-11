import test from 'node:test';
import assert from 'node:assert/strict';

import {
  compareVersions,
  selectTargetVersion,
  classifyTrack,
  normalizeScaInput
} from '../lib/sca-normalizer.mjs';
import { TRACKS } from '../lib/state-machine.mjs';

test('compareVersions compares semver and 2-part Maven versions accurately', () => {
  assert.equal(compareVersions('1.9', '1.12.0'), -1);
  assert.equal(compareVersions('1.33', '2.0'), -1);
  assert.equal(compareVersions('2.2', '2.2.0'), 0);
  assert.equal(compareVersions('4.1.1', '4.0.2'), 1);
});

test('selectTargetVersion prefers latest EOL-safe same-major minor/patch first', () => {
  const res = selectTargetVersion({
    packageKey: 'org.apache.commons:commons-text',
    installedVersion: '1.9',
    fixedVersions: ['1.10.0', '1.11.0', '1.12.0'],
    referenceDate: '2026-12-11',
    minEolMonths: 3
  });
  assert.equal(res.selectedVersion, '1.12.0');
  assert.equal(res.upgradeKind, 'SAME_MAJOR');
  assert.equal(res.rejectedImminentEol.length, 0);
});

test('selectTargetVersion rejects imminent-EOL Spring Boot 4.0.x (< 3 months) and chooses 4.1.x', () => {
  const res = selectTargetVersion({
    packageKey: 'org.springframework.boot:spring-boot-starter-web',
    installedVersion: '3.4.5',
    fixedVersions: ['4.0.2', '4.1.1'],
    referenceDate: '2026-12-11',
    minEolMonths: 3
  });
  assert.equal(res.selectedVersion, '4.1.1');
  assert.equal(res.upgradeKind, 'MAJOR');
  assert.equal(res.rejectedImminentEol.length, 1);
  assert.equal(res.rejectedImminentEol[0].version, '4.0.2');
  assert.ok(res.rejectedImminentEol[0].remainingDays < 90);
});

test('selectTargetVersion escalates to NONE when all fixed versions are EOL or none exist', () => {
  const eolLib = selectTargetVersion({
    packageKey: 'commons-httpclient:commons-httpclient',
    installedVersion: '3.1',
    fixedVersions: [],
    referenceDate: '2026-12-11',
    minEolMonths: 3
  });
  assert.equal(eolLib.selectedVersion, null);
  assert.equal(eolLib.upgradeKind, 'NONE');

  const onlyImminent = selectTargetVersion({
    packageKey: 'org.springframework.boot:spring-boot-starter-web',
    installedVersion: '3.4.5',
    fixedVersions: ['4.0.2'],
    referenceDate: '2026-12-11',
    minEolMonths: 3
  });
  assert.equal(onlyImminent.selectedVersion, null);
  assert.equal(onlyImminent.upgradeKind, 'NONE');
  assert.equal(onlyImminent.rejectedImminentEol.length, 1);
});

test('classifyTrack routes all 5 tracks deterministically', () => {
  const baseDate = { referenceDate: '2026-12-11', minEolMonths: 3 };

  // Track A: Unreachable symbol -> OpenVEX
  const trackA = classifyTrack(
    {
      cveId: 'CVE-2021-29425',
      packageKey: 'commons-io:commons-io',
      installedVersion: '2.6',
      fixedVersions: ['2.7', '2.16.1']
    },
    { status: 'UNREACHABLE', packageReferenceCount: 2, symbolMatchCount: 0, transitiveDependents: 0 },
    baseDate
  );
  assert.equal(trackA.track, TRACKS.OPENVEX_NOT_AFFECTED);
  assert.equal(trackA.tier, 0);

  // Track B: Dead dependency -> Safe Removal
  const trackB = classifyTrack(
    {
      cveId: 'CVE-2015-7501',
      packageKey: 'commons-collections:commons-collections',
      installedVersion: '3.2.1',
      fixedVersions: ['3.2.2']
    },
    { status: 'UNREACHABLE', packageReferenceCount: 0, symbolMatchCount: 0, transitiveDependents: 0 },
    baseDate
  );
  assert.equal(trackB.track, TRACKS.DEAD_DEPENDENCY_REMOVAL);
  assert.equal(trackB.tier, 1);

  // Track C: Minor first
  const trackC = classifyTrack(
    {
      cveId: 'CVE-2022-42889',
      packageKey: 'org.apache.commons:commons-text',
      installedVersion: '1.9',
      fixedVersions: ['1.10.0', '1.12.0']
    },
    { status: 'REACHABLE', packageReferenceCount: 1, symbolMatchCount: 1, transitiveDependents: 0 },
    baseDate
  );
  assert.equal(trackC.track, TRACKS.MINOR_OR_PATCH_UPGRADE);
  assert.equal(trackC.targetVersion, '1.12.0');

  // Track D: Major deep dive
  const trackD = classifyTrack(
    {
      cveId: 'CVE-2022-1471',
      packageKey: 'org.yaml:snakeyaml',
      installedVersion: '1.33',
      fixedVersions: ['2.0', '2.2']
    },
    { status: 'REACHABLE', packageReferenceCount: 1, symbolMatchCount: 2, transitiveDependents: 0 },
    baseDate
  );
  assert.equal(trackD.track, TRACKS.MAJOR_UPGRADE_DEEP_DIVE);
  assert.equal(trackD.targetVersion, '2.2');

  // Track E: No upstream fix
  const trackE = classifyTrack(
    {
      cveId: 'CVE-2014-3577',
      packageKey: 'commons-httpclient:commons-httpclient',
      installedVersion: '3.1',
      fixedVersions: []
    },
    { status: 'REACHABLE', packageReferenceCount: 1, symbolMatchCount: 2, transitiveDependents: 0 },
    baseDate
  );
  assert.equal(trackE.track, TRACKS.NO_FIX_REMEDIATION_PLAN);
  assert.equal(trackE.tier, 4);
});

test('normalizeScaInput enriches bare CSV (github_url, cve_id) using air-gapped catalog and repo inventory', () => {
  const findings = normalizeScaInput(
    [
      { repoUrl: 'https://github.hkbank.internal/payments/remit', cveId: 'CVE-2022-1471' },
      { repoUrl: 'https://github.hkbank.internal/payments/remit', cveId: 'CVE-2014-3577' }
    ],
    {
      format: 'csv',
      repoInventory: {
        components: [
          { group: 'org.yaml', name: 'snakeyaml', version: '1.33', purl: 'pkg:maven/org.yaml/snakeyaml@1.33' },
          { group: 'commons-httpclient', name: 'commons-httpclient', version: '3.1', purl: 'pkg:maven/commons-httpclient/commons-httpclient@3.1' }
        ]
      }
    }
  );
  assert.equal(findings.length, 2);
  assert.equal(findings[0].cveId, 'CVE-2022-1471');
  assert.equal(findings[0].installedVersion, '1.33');
  assert.equal(findings[0].packageKey, 'org.yaml:snakeyaml');
  assert.ok(findings[0].priorityScore > findings[1].priorityScore);
});
