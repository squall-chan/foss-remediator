import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { lookupReliableCveFix, lookupReliableCveFixesBatch, parseNvdAdvisory, parseOsvAdvisory } from '../lib/advisory-lookup.mjs';
import { parseNexusUrls, queryNexusAvailableVersions, queryNexusAvailableVersionsBatch, reconcileFixWithNexus } from '../lib/nexus-registry.mjs';
import { runParallelPortfolio } from '../lib/portfolio-orchestrator.mjs';
import { validateMarkdownFormat } from '../lib/markdown-lint.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '../..');

test('lookupReliableCveFix queries OSV.dev and NVD APIs, deduplicates via cache, and falls back gracefully offline', async () => {
  const calls = [];
  const mockFetch = async (url) => {
    calls.push(url);
    if (url.includes('api.osv.dev')) {
      return {
        ok: true,
        status: 200,
        text: async () =>
          JSON.stringify({
            id: 'CVE-2022-42889',
            summary: 'Apache Commons Text interpolation RCE',
            affected: [
              {
                package: { ecosystem: 'Maven', name: 'org.apache.commons:commons-text' },
                ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '1.5' }, { fixed: '1.10.0' }, { fixed: '1.12.0' }] }]
              }
            ],
            references: [{ url: 'https://nvd.nist.gov/vuln/detail/CVE-2022-42889' }]
          })
      };
    }
    return { ok: false, status: 404, text: async () => '' };
  };

  const cache = new Map();
  const r1 = await lookupReliableCveFix('CVE-2022-42889', {
    packageKey: 'org.apache.commons:commons-text',
    ecosystem: 'java-maven',
    allowNetwork: true,
    fetchImpl: mockFetch,
    cache
  });
  const callsAfterR1 = calls.length;
  const r2 = await lookupReliableCveFix('CVE-2022-42889', {
    packageKey: 'org.apache.commons:commons-text',
    ecosystem: 'java-maven',
    allowNetwork: true,
    fetchImpl: mockFetch,
    cache
  });

  assert.equal(calls.length, callsAfterR1, 'Repeated lookup for same CVE must be served from cache (0 extra HTTP calls)');
  assert.equal(calls.filter((u) => u.includes('api.osv.dev')).length, 1, 'OSV must only be queried once');
  assert.equal(r1.status, 'EXTERNAL_SOURCE_VERIFIED');
  assert.ok(r1.sources.includes('osv.dev'));
  assert.ok(r1.fixedVersions.includes('1.10.0'));
  assert.ok(r1.fixedVersions.includes('1.12.0'));
  assert.deepEqual(r2, r1);

  // Verify NVD parser extracts versionEndExcluding and CVSS
  const parsedNvd = parseNvdAdvisory({
    vulnerabilities: [
      {
        cve: {
          id: 'CVE-2023-99901',
          descriptions: [{ lang: 'en', value: 'Sample NVD advisory description' }],
          metrics: { cvssMetricV31: [{ cvssData: { baseScore: 8.8, baseSeverity: 'HIGH' } }] },
          configurations: [
            { nodes: [{ cpeMatch: [{ vulnerable: true, versionEndExcluding: '2.4.5' }] }] }
          ]
        }
      }
    ]
  });
  assert.equal(parsedNvd.severity, 'HIGH');
  assert.equal(parsedNvd.cvss, 8.8);
  assert.deepEqual(parsedNvd.fixedVersions, ['2.4.5']);

  // Verify graceful offline fallback when network throws
  const offline = await lookupReliableCveFix('CVE-2022-42889', {
    packageKey: 'org.apache.commons:commons-text',
    ecosystem: 'java-maven',
    allowNetwork: true,
    fetchImpl: async () => {
      throw new Error('ENOTFOUND api.osv.dev');
    }
  });
  assert.equal(offline.status, 'OFFLINE_CATALOG_FALLBACK');
  assert.ok(offline.fixedVersions.includes('1.12.0'));
  assert.ok(offline.warnings.length >= 1);
});

test('queryNexusAvailableVersions and reconcileFixWithNexus select best non-quarantined Nexus minor fix or flag Nexus gaps', async () => {
  // Mock Nexus REST v1 returning 1.9 (quarantined), 1.10.0 (available), 1.11.0 (available), 1.12.0 missing
  const nexusMockFetch = async (url) => {
    assert.match(url, /service\/rest\/v1\/search/);
    return {
      ok: true,
      status: 200,
      text: async () =>
        JSON.stringify({
          items: [
            { version: '1.9', quarantined: true },
            { version: '1.10.0', quarantined: false },
            { version: '1.11.0', quarantined: false }
          ]
        })
    };
  };

  const nexusInfo = await queryNexusAvailableVersions({
    ecosystem: 'java-maven',
    packageKey: 'org.apache.commons:commons-text',
    nexusUrl: 'https://nexus.hkbank.internal',
    fetchImpl: nexusMockFetch
  });
  assert.equal(nexusInfo.queried, true);
  assert.deepEqual(nexusInfo.availableVersions, ['1.10.0', '1.11.0']);
  assert.deepEqual(nexusInfo.quarantinedVersions, ['1.9']);

  const recon = reconcileFixWithNexus({
    packageKey: 'org.apache.commons:commons-text',
    installedVersion: '1.9',
    reliableFixedVersions: ['1.10.0', '1.11.0', '1.12.0'],
    nexusInfo,
    referenceDate: '2026-12-14'
  });
  assert.equal(recon.status, 'MATCHED_OLDER_NEXUS_VERSION');
  assert.equal(recon.selectedVersion, '1.11.0');
  assert.equal(recon.upgradeKind, 'SAME_MAJOR');
  assert.deepEqual(recon.unavailableOrQuarantinedInNexus, [{ version: '1.12.0', reason: 'not-found-in-nexus' }]);

  // When Nexus has NO reliable fix available (e.g. all fixed versions quarantined/missing)
  const missingRecon = reconcileFixWithNexus({
    packageKey: 'org.apache.commons:commons-text',
    installedVersion: '1.9',
    reliableFixedVersions: ['1.12.0'],
    nexusInfo: { queried: true, availableVersions: ['1.8'], quarantinedVersions: ['1.9', '1.12.0'] },
    referenceDate: '2026-12-14'
  });
  assert.equal(missingRecon.status, 'RELIABLE_FIX_MISSING_IN_NEXUS');
  assert.equal(missingRecon.selectedVersion, null);
  assert.equal(missingRecon.upgradeKind, 'NONE');
});

test('Non-stop best-effort pipeline reconciles against Nexus, finishes all 5 tracks, and ALWAYS generates Markdown reports even when build fails', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-nonstop-e2e-'));
  const outDir = path.join(tmpDir, 'out');
  const workRoot = path.join(tmpDir, 'work');

  const csvPath = path.join(ROOT, 'examples', 'sample-ci-scan-report.csv');
  const repoMap = {
    'https://github.hkbank.internal/payments/hk-remittance-service': path.join(
      ROOT,
      'examples',
      'java-springboot-remittance'
    )
  };

  // External reliable advisory says commons-text fixed in 1.10.0, 1.11.0, 1.12.0;
  // Internal Nexus quarantined 1.9 and only mirrors 1.10.0 & 1.11.0 (not 1.12.0 yet!)
  const nexusVersionMap = {
    'org.apache.commons:commons-text': {
      availableVersions: ['1.10.0', '1.11.0'],
      quarantinedVersions: ['1.9']
    },
    'org.yaml:snakeyaml': {
      availableVersions: ['2.0', '2.1', '2.2'],
      quarantinedVersions: ['1.33']
    },
    'commons-collections:commons-collections': { availableVersions: [], quarantinedVersions: ['3.2.1'] },
    'commons-io:commons-io': { availableVersions: ['2.6', '2.16.1'], quarantinedVersions: [] },
    'commons-httpclient:commons-httpclient': { availableVersions: [], quarantinedVersions: ['3.1'] }
  };

  // Simulate post-remediation build STILL failing (e.g., due to remaining quarantined snakeyaml/httpclient or test error)
  const postBuildProbe = async () => ({
    passed: false,
    error: '[ERROR] Build failed: remaining artifact commons-httpclient:3.1 still quarantined by Nexus Firewall (HTTP 403)'
  });

  const run = await runParallelPortfolio({
    csvPath,
    repoMap,
    nexusVersionMap,
    postBuildProbe,
    workRoot,
    outDir,
    concurrency: 2,
    runId: 'nonstop-fail-demo',
    referenceDate: '2026-12-14'
  });

  const app = run.metrics.apps[0];
  assert.equal(app.status, 'COMPLETED', 'Worker must complete all tracks and generate reports instead of crashing');
  assert.equal(app.buildStatus, 'BUILD_BLOCKED_QUARANTINE');

  // Verify commons-text was upgraded to 1.11.0 (best non-quarantined Nexus version matching reliable source!)
  const commonsText = app.cves.find((c) => c.cveId === 'CVE-2022-42889');
  assert.equal(commonsText.targetVersion, '1.11.0');
  assert.equal(commonsText.nexusComparisonStatus, 'MATCHED_OLDER_NEXUS_VERSION');
  assert.equal(commonsText.cleared, true);
  const patchedPom = fs.readFileSync(path.join(app.repoDir, 'pom.xml'), 'utf8');
  assert.match(patchedPom, /1\.11\.0/);

  // Verify pipeline DID NOT STOP MIDWAY — Track D (major) and Track E (no-fix) both completed full analysis + test plans!
  const snakeyaml = app.cves.find((c) => c.cveId === 'CVE-2022-1471');
  const httpclient = app.cves.find((c) => c.cveId === 'CVE-2014-3577');
  assert.equal(snakeyaml.track, 'MAJOR_UPGRADE_DEEP_DIVE');
  assert.ok(fs.existsSync(snakeyaml.proposalPath), 'Track D COVERAGE_IMPACT_AND_TEST_PROPOSAL.md must be written');
  assert.equal(httpclient.track, 'NO_FIX_REMEDIATION_PLAN');
  assert.ok(fs.existsSync(httpclient.proposalPath), 'Track E REMEDIATION_PLAN_PROPOSAL.md must be written');

  // Verify Markdown reports were generated and document buildStatus + Nexus reconciliation cleanly!
  assert.ok(fs.existsSync(app.reviewReportPath));
  const reviewMd = fs.readFileSync(app.reviewReportPath, 'utf8');
  assert.match(reviewMd, /\*\*Build Status:\*\* \*\*BUILD_BLOCKED_QUARANTINE\*\*/);
  assert.equal(validateMarkdownFormat(reviewMd).valid, true);

  const deepDiveText = fs.readFileSync(commonsText.deepDivePath, 'utf8');
  assert.match(deepDiveText, /## External Reliable Source vs\. Internal Nexus Reconciliation/);
  assert.match(deepDiveText, /MATCHED_OLDER_NEXUS_VERSION/);
  assert.match(deepDiveText, /`1\.11\.0`/);
  assert.equal(validateMarkdownFormat(deepDiveText).valid, true);

  const execMd = fs.readFileSync(run.outputs.executiveSummaryPath, 'utf8');
  assert.match(execMd, /BUILD_BLOCKED_QUARANTINE/);
  assert.equal(validateMarkdownFormat(execMd).valid, true);

  // Also test generic BUILD_FAILED (non-quarantine compile/test failure) still emits all Markdown reports!
  const runCompileFail = await runParallelPortfolio({
    csvPath,
    repoMap,
    postBuildProbe: async () => ({ passed: false, error: 'Compilation error: cannot find symbol in test class' }),
    workRoot: path.join(tmpDir, 'work2'),
    outDir: path.join(tmpDir, 'out2'),
    concurrency: 1,
    runId: 'compile-fail-demo',
    referenceDate: '2026-12-14'
  });
  const failApp = runCompileFail.metrics.apps[0];
  assert.equal(failApp.buildStatus, 'BUILD_FAILED');
  const failReviewMd = fs.readFileSync(failApp.reviewReportPath, 'utf8');
  assert.match(failReviewMd, /\*\*Build Status:\*\* \*\*BUILD_FAILED\*\*/);
  assert.match(failReviewMd, /Compilation error/);
  assert.equal(validateMarkdownFormat(failReviewMd).valid, true);
});

test('CLI advisory-lookup and nexus-check commands work cleanly', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-cli-adv-'));
  const nexusMapFile = path.join(tmpDir, 'nexus-map.json');
  fs.writeFileSync(
    nexusMapFile,
    JSON.stringify({
      'org.apache.commons:commons-text': { availableVersions: ['1.10.0', '1.11.0'], quarantinedVersions: ['1.9'] }
    }),
    'utf8'
  );

  const advOut = JSON.parse(
    execFileSync(process.execPath, [path.join(ROOT, 'harness', 'cli.mjs'), 'advisory-lookup', '--cve', 'CVE-2022-42889'], {
      encoding: 'utf8'
    })
  );
  assert.ok(advOut.fixedVersions.includes('1.12.0'));

  const nexusOut = JSON.parse(
    execFileSync(
      process.execPath,
      [
        path.join(ROOT, 'harness', 'cli.mjs'),
        'nexus-check',
        '--cve',
        'CVE-2022-42889',
        '--pkg',
        'org.apache.commons:commons-text',
        '--installed',
        '1.9',
        '--nexus-map',
        nexusMapFile,
        '--ref-date',
        '2026-12-14'
      ],
      { encoding: 'utf8' }
    )
  );
  assert.equal(nexusOut.reconciliation.selectedVersion, '1.11.0');
  assert.equal(nexusOut.reconciliation.status, 'MATCHED_OLDER_NEXUS_VERSION');
});

test('lookupReliableCveFixesBatch runs external CVE searches concurrently and deduplicates identical CVEs', async () => {
  let inFlight = 0;
  let maxInFlight = 0;
  let osvCalls = 0;
  const mockFetch = async (url) => {
    if (url.includes('api.osv.dev')) {
      osvCalls += 1;
      inFlight += 1;
      maxInFlight = Math.max(maxInFlight, inFlight);
      await new Promise((r) => setTimeout(r, 25));
      inFlight -= 1;
      const cve = url.split('/').pop();
      return {
        ok: true,
        status: 200,
        text: async () =>
          JSON.stringify({
            id: cve,
            affected: [{ package: { ecosystem: 'Maven', name: 'org.example:demo' }, ranges: [{ events: [{ fixed: '2.0.1' }] }] }]
          })
      };
    }
    return { ok: false, status: 404, text: async () => '{}' };
  };

  const { resultsByKey, queriedCount } = await lookupReliableCveFixesBatch(
    [
      { cveId: 'CVE-2026-10001' },
      { cveId: 'CVE-2026-10002' },
      { cveId: 'CVE-2026-10003' },
      { cveId: 'CVE-2026-10004' },
      { cveId: 'CVE-2026-10001' } // duplicate should be deduplicated
    ],
    { concurrency: 4, allowNetwork: true, fetchImpl: mockFetch }
  );

  assert.equal(queriedCount, 4);
  assert.equal(osvCalls, 4);
  assert.ok(maxInFlight >= 2, `Expected concurrent in-flight OSV calls >= 2, got ${maxInFlight}`);
  assert.deepEqual(resultsByKey.get('CVE-2026-10003').fixedVersions, ['2.0.1']);
});

test('Multi-Nexus parallel triage queries multiple internal registries concurrently and fail-safe honors quarantines across all registries', async () => {
  const urls = parseNexusUrls({
    nexusUrls: 'https://nexus-hk.internal, https://nexus-sg.internal; https://artifactory-uk.internal/artifactory/maven'
  });
  assert.equal(urls.length, 3);

  const queriedUrls = [];
  const mockFetch = async (url) => {
    queriedUrls.push(url);
    if (url.startsWith('https://nexus-hk.internal/service/rest/v1/search')) {
      return {
        ok: true,
        status: 200,
        text: async () =>
          JSON.stringify({
            items: [
              { version: '1.9', quarantined: true },
              { version: '1.10.0', quarantined: false },
              { version: '1.11.0', quarantined: false }
            ]
          })
      };
    }
    if (url.startsWith('https://nexus-sg.internal/service/rest/v1/search')) {
      return {
        ok: true,
        status: 200,
        text: async () =>
          JSON.stringify({
            items: [
              { version: '1.11.0', quarantined: true }, // Quarantined in SG Nexus Firewall -> must be excluded fail-safe!
              { version: '1.12.0', quarantined: false }
            ]
          })
      };
    }
    return { ok: false, status: 503, text: async () => 'unavailable' };
  };

  const { resultsByKey } = await queryNexusAvailableVersionsBatch(
    [{ ecosystem: 'java-maven', packageKey: 'org.apache.commons:commons-text' }],
    {
      nexusUrls: urls,
      fetchImpl: mockFetch
    }
  );

  const info = resultsByKey.get('org.apache.commons:commons-text');
  assert.equal(info.queried, true);
  assert.equal(info.registrySources.length, 2);
  // 1.12.0 available from SG, 1.10.0 from HK; 1.9 and 1.11.0 excluded because quarantined in at least one internal Nexus!
  assert.deepEqual(info.availableVersions, ['1.10.0', '1.12.0']);
  assert.deepEqual(info.quarantinedVersions, ['1.9', '1.11.0']);
  assert.ok(queriedUrls.some((u) => u.startsWith('https://nexus-hk.internal')));
  assert.ok(queriedUrls.some((u) => u.startsWith('https://nexus-sg.internal')));
});
