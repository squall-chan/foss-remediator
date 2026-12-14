import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import { loadIntelBundle, prefetchIntelBundle } from '../lib/intel-prefetch.mjs';
import { validateMarkdownFormat } from '../lib/markdown-lint.mjs';
import { runParallelPortfolio } from '../lib/portfolio-orchestrator.mjs';
import { enrichCsvRowsWithSonatypeIq, fetchSonatypeIqReport, parseSonatypeIqRef } from '../lib/sonatype-iq.mjs';

function makeTmpDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function writeJavaRepo(dir, commonsTextVer = '1.9') {
  fs.mkdirSync(path.join(dir, 'src/main/java/com/hkbank/app'), { recursive: true });
  fs.writeFileSync(
    path.join(dir, 'pom.xml'),
    `<?xml version="1.0" encoding="UTF-8"?>
<project>
  <groupId>com.hkbank</groupId>
  <artifactId>sandbox-app</artifactId>
  <version>1.0.0</version>
  <dependencies>
    <dependency>
      <groupId>org.apache.commons</groupId>
      <artifactId>commons-text</artifactId>
      <version>${commonsTextVer}</version>
    </dependency>
  </dependencies>
</project>`,
    'utf8'
  );
  fs.writeFileSync(
    path.join(dir, 'src/main/java/com/hkbank/app/App.java'),
    `package com.hkbank.app;
import org.apache.commons.text.StringSubstitutor;
public class App { public String fmt(String s) { return StringSubstitutor.createInterpolator().replace(s); } }
`,
    'utf8'
  );
}

test('Origin circuit breaker trips on first network/sandbox error and skips subsequent URLs and apps in 0ms', async () => {
  let fetchCalls = 0;
  const deadSandboxFetch = async () => {
    fetchCalls += 1;
    const err = new Error('getaddrinfo ENOTFOUND iq.hkbank.internal');
    err.code = 'ENOTFOUND';
    throw err;
  };

  const unreachableOrigins = new Set();
  const r1 = await fetchSonatypeIqReport('https://iq.hkbank.internal/ui/links/application/app1/report/rep1', {
    fetchImpl: deadSandboxFetch,
    unreachableOrigins
  });
  assert.equal(r1.loaded, false);
  assert.equal(r1.source, 'sandbox-unreachable');
  // Must stop after 1st candidate URL (not burn 3 candidate URLs on dead network!)
  assert.equal(fetchCalls, 1);
  assert.equal(unreachableOrigins.has('https://iq.hkbank.internal'), true);

  // Second app on the same unreachable IQ origin skips HTTP completely in 0ms
  const r2 = await fetchSonatypeIqReport('https://iq.hkbank.internal/ui/links/application/app2/report/rep2', {
    fetchImpl: deadSandboxFetch,
    unreachableOrigins
  });
  assert.equal(r2.loaded, false);
  assert.equal(r2.source, 'circuit-breaker-unreachable');
  assert.equal(fetchCalls, 1, 'Circuit breaker must prevent any further HTTP attempts to the unreachable origin');
});

test('Offline sandbox mode skips all HTTP calls to Sonatype IQ and annotates iqFallbackStatus cleanly', async () => {
  let fetchCalls = 0;
  const spyFetch = async () => {
    fetchCalls += 1;
    throw new Error('Should never be called in offline mode');
  };

  const res = await enrichCsvRowsWithSonatypeIq(
    [
      {
        repoUrl: 'https://git/app1',
        cveId: 'CVE-2022-42889',
        sonatypeIqReport: 'https://iq.hkbank.internal/ui/links/application/app1/report/rep1'
      }
    ],
    { offline: true, fetchImpl: spyFetch }
  );

  assert.equal(fetchCalls, 0);
  assert.equal(res.iqSummary.reportsReferenced, 1);
  assert.equal(res.iqSummary.reportsLoaded, 0);
  assert.equal(res.iqSummary.reportsUnreachable, 1);
  assert.equal(res.iqSummary.fallbackActive, true);
  assert.equal(res.rows[0].iqFallbackStatus.available, false);
  assert.equal(res.rows[0].iqFallbackStatus.source, 'offline-sandbox');
});

test('Degraded-mode E2E: unreachable Sonatype IQ falls back to OSV/catalog + manifest, remediates CVE, and discloses fallback in reports', async () => {
  const base = makeTmpDir('foss-iq-degraded-');
  const app1 = path.join(base, 'app1');
  const app2 = path.join(base, 'app2');
  const outDir = path.join(base, 'out');
  writeJavaRepo(app1, '1.9');
  writeJavaRepo(app2, '1.9');

  // Minimal CSV with NO package_key — normally IQ would supply it, but IQ is unreachable in the sandbox!
  const csvPath = path.join(base, 'intake.csv');
  fs.writeFileSync(
    csvPath,
    [
      'github_url,cve_id,sonatype_iq_report',
      'https://git/app1,CVE-2022-42889,https://iq.hkbank.internal/ui/links/application/app1/report/r1',
      'https://git/app2,CVE-2022-42889,https://iq.hkbank.internal/ui/links/application/app2/report/r2'
    ].join('\n') + '\n',
    'utf8'
  );

  let iqFetchCalls = 0;
  const deadIqFetch = async () => {
    iqFetchCalls += 1;
    const err = new Error('connect ECONNREFUSED 10.0.0.5:443');
    err.code = 'ECONNREFUSED';
    throw err;
  };

  const res = await runParallelPortfolio({
    csvPath,
    repoMap: { 'https://git/app1': app1, 'https://git/app2': app2 },
    outDir,
    workRoot: path.join(outDir, 'workspaces'),
    concurrency: 1,
    iqFetchImpl: deadIqFetch,
    referenceDate: '2026-12-15',
    runId: 'iq-sandbox-degraded',
    skipBuildExec: true
  });

  // Circuit breaker shared across portfolio: only 1 network attempt total across both apps!
  assert.equal(iqFetchCalls, 1);
  assert.equal(res.metrics.clearedTotal, 2);

  const reviewMd = fs.readFileSync(res.metrics.apps[0].reviewReportPath, 'utf8');
  assert.equal(validateMarkdownFormat(reviewMd).valid, true);
  assert.match(reviewMd, /Sonatype IQ Failover Notice/);
  assert.match(reviewMd, /prefetch-intel/);

  const deepDiveMd = fs.readFileSync(res.metrics.apps[0].cves[0].deepDivePath, 'utf8');
  assert.equal(validateMarkdownFormat(deepDiveMd).valid, true);
  assert.match(deepDiveMd, /UNREACHABLE_IN_SANDBOX/);
});

test('Host-to-sandbox E2E: prefetchIntelBundle caches IQ + OSV + KEV + Nexus outside sandbox, then --intel-dir --offline runs with ZERO network calls', async () => {
  const base = makeTmpDir('foss-intel-handoff-');
  const appDir = path.join(base, 'app1');
  const intelDir = path.join(base, 'intel-bundle');
  const outDir = path.join(base, 'out');
  writeJavaRepo(appDir, '1.9');

  const csvPath = path.join(base, 'intake.csv');
  fs.writeFileSync(
    csvPath,
    [
      'github_url,cve_id,package_key,installed_version,sonatype_iq_report',
      'https://git/app1,CVE-2022-42889,org.apache.commons:commons-text,1.9,https://iq.hkbank.internal/ui/links/application/app1/report/rep-999'
    ].join('\n') + '\n',
    'utf8'
  );

  // Step A: Run outside sandbox with mocked corporate IQ + OSV + Nexus responses
  const mockIqFetch = async (url) => ({
    ok: true,
    status: 200,
    headers: { get: () => 'application/json' },
    text: async () =>
      JSON.stringify(
        url.endsWith('/policy')
          ? {
              components: [
                {
                  packageUrl: 'pkg:maven/org.apache.commons/commons-text@1.9',
                  violations: [
                    {
                      policyName: 'HKBank-Critical-CVSS',
                      policyThreatLevel: 10,
                      policyThreatCategory: 'SECURITY',
                      waived: false,
                      constraints: [{ conditions: [{ conditionSummary: 'CVE-2022-42889 >= 9.0' }] }]
                    }
                  ]
                }
              ]
            }
          : {
              components: [
                {
                  packageUrl: 'pkg:maven/org.apache.commons/commons-text@1.9',
                  componentIdentifier: {
                    format: 'maven',
                    coordinates: { groupId: 'org.apache.commons', artifactId: 'commons-text', version: '1.9' }
                  },
                  dependencyData: { directDependency: true },
                  securityData: {
                    securityIssues: [{ reference: 'CVE-2022-42889', severity: 9.8, cwe: 'CWE-94' }]
                  },
                  remediation: {
                    versionChanges: [
                      {
                        type: 'next-no-violations',
                        data: { component: { packageUrl: 'pkg:maven/org.apache.commons/commons-text@1.11.0' } }
                      }
                    ]
                  }
                }
              ]
            }
      )
  });

  const mockNexusFetch = async () => ({
    ok: true,
    status: 200,
    text: async () =>
      JSON.stringify({
        items: [{ version: '1.10.0' }, { version: '1.11.0' }]
      })
  });

  const manifest = await prefetchIntelBundle({
    csvPath,
    outDir: intelDir,
    nexusUrl: 'https://nexus.hkbank.internal',
    allowLiveAdvisory: false,
    iqFetchImpl: mockIqFetch,
    nexusFetchImpl: mockNexusFetch
  });

  assert.equal(manifest.counts.iqReportsCached, 1);
  assert.equal(manifest.counts.cvesCached, 1);
  assert.equal(manifest.counts.nexusPackagesCached, 1);

  const loaded = loadIntelBundle(intelDir);
  assert.equal(loaded.loaded, true);
  assert.ok(loaded.iqReportMap['https://iq.hkbank.internal/ui/links/application/app1/report/rep-999']);

  // Step B: Run INSIDE zero-network sandbox with --intel-dir + --offline; ANY fetch call fails the test!
  const forbiddenFetch = async (url) => {
    throw new Error(`Sandbox network violation: unexpected fetch to ${url}`);
  };

  const res = await runParallelPortfolio({
    csvPath,
    repoMap: { 'https://git/app1': appDir },
    outDir,
    workRoot: path.join(outDir, 'workspaces'),
    intelDir,
    offline: true,
    iqFetchImpl: forbiddenFetch,
    advisoryFetchImpl: forbiddenFetch,
    nexusFetchImpl: forbiddenFetch,
    referenceDate: '2026-12-15',
    runId: 'sandbox-prefetched-intel',
    skipBuildExec: true
  });

  const app = res.metrics.apps[0];
  assert.equal(app.iqSummary.reportsLoaded, 1);
  assert.equal(app.iqSummary.fallbackActive, false);
  // Nexus map only had 1.10.0 & 1.11.0 (not 1.12.0), so reconciled to 1.11.0 completely offline!
  assert.equal(app.cves[0].targetVersion, '1.11.0');
  assert.equal(app.cves[0].cleared, true);

  const deepDiveMd = fs.readFileSync(app.cves[0].deepDivePath, 'utf8');
  assert.equal(validateMarkdownFormat(deepDiveMd).valid, true);
  assert.match(deepDiveMd, /HKBank-Critical-CVSS/);
  assert.doesNotMatch(deepDiveMd, /UNREACHABLE_IN_SANDBOX/);
});

test('Auto-failover on IQ timeout: when Sonatype IQ times out, automatically queries external OSV.dev/NVD even without --live-advisory', async () => {
  const base = makeTmpDir('foss-iq-timeout-failover-');
  const appDir = path.join(base, 'app1');
  const outDir = path.join(base, 'out');
  writeJavaRepo(appDir, '1.9');

  // Use a synthetic uncataloged CVE so remediation ONLY succeeds if auto-failover hits external OSV.dev!
  const csvPath = path.join(base, 'intake.csv');
  fs.writeFileSync(
    csvPath,
    [
      'github_url,cve_id,sonatype_iq_report',
      'https://git/app1,CVE-2026-99111,https://iq.hkbank.internal/ui/links/application/app1/report/hanging'
    ].join('\n') + '\n',
    'utf8'
  );

  let iqCalls = 0;
  const hangingIqFetch = async (_url, { signal }) => {
    iqCalls += 1;
    return new Promise((_resolve, reject) => {
      signal.addEventListener('abort', () => {
        const err = new Error('The operation was aborted');
        err.name = 'AbortError';
        reject(err);
      });
    });
  };

  const externalQueriedUrls = [];
  const mockExternalFetch = async (url) => {
    externalQueriedUrls.push(url);
    if (url.includes('api.osv.dev')) {
      return {
        ok: true,
        status: 200,
        text: async () =>
          JSON.stringify({
            id: 'CVE-2026-99111',
            summary: 'Synthetic commons-text issue resolved via OSV auto-failover',
            affected: [
              {
                package: { ecosystem: 'Maven', name: 'org.apache.commons:commons-text' },
                ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '1.0' }, { fixed: '1.11.0' }] }]
              }
            ]
          })
      };
    }
    return { ok: false, status: 404, text: async () => '{}' };
  };

  const res = await runParallelPortfolio({
    csvPath,
    repoMap: { 'https://git/app1': appDir },
    outDir,
    workRoot: path.join(outDir, 'workspaces'),
    allowLiveAdvisory: false, // Deliberately false — IQ timeout must trigger external search automatically!
    iqTimeoutMs: 40, // Fast deterministic test of the 10s timeout guard
    iqFetchImpl: hangingIqFetch,
    advisoryFetchImpl: mockExternalFetch,
    referenceDate: '2026-12-15',
    runId: 'iq-timeout-external-failover',
    skipBuildExec: true
  });

  // IQ timed out after 1 attempt (circuit breaker stopped retrying candidate URLs)
  assert.equal(iqCalls, 1);
  // External OSV.dev was AUTOMATICALLY queried on IQ timeout!
  assert.ok(externalQueriedUrls.some((u) => u.includes('api.osv.dev/v1/vulns/CVE-2026-99111')));

  const app = res.metrics.apps[0];
  assert.equal(app.cves[0].packageKey, 'org.apache.commons:commons-text');
  assert.equal(app.cves[0].targetVersion, '1.11.0');
  assert.equal(app.cves[0].cleared, true);
  assert.equal(app.cves[0].advisoryStatus, 'EXTERNAL_SOURCE_VERIFIED');

  const patchedPom = fs.readFileSync(path.join(app.repoDir, 'pom.xml'), 'utf8');
  assert.match(patchedPom, /<version>1\.11\.0<\/version>/);
});

test('parseSonatypeIqRef never hardcodes IQ URLs: supports custom internal host/port, reverse-proxy subpaths, and user-supplied --iq-url / SONATYPE_IQ_URL', () => {
  // 1. Custom internal host + non-standard port
  const p1 = parseSonatypeIqRef('https://my-bank-iq.corp.local:8070/ui/links/application/pay-svc/report/rep-101');
  assert.equal(p1.candidateUrls[0], 'https://my-bank-iq.corp.local:8070/api/v2/applications/pay-svc/reports/rep-101/raw');
  assert.equal(p1.candidateUrls[1], 'https://my-bank-iq.corp.local:8070/api/v2/applications/pay-svc/reports/rep-101/policy');

  // 2. Reverse-proxy mounted under subpath (/nexus-iq)
  const p2 = parseSonatypeIqRef('https://sec-tools.internal/nexus-iq/ui/links/application/fx-svc/report/rep-202');
  assert.equal(p2.candidateUrls[0], 'https://sec-tools.internal/nexus-iq/api/v2/applications/fx-svc/reports/rep-202/raw');
  assert.equal(p2.candidateUrls[1], 'https://sec-tools.internal/nexus-iq/api/v2/applications/fx-svc/reports/rep-202/policy');

  // 3. Relative report path resolved dynamically against user-supplied --iq-url / SONATYPE_IQ_URL
  const p3 = parseSonatypeIqRef('/ui/links/application/core-api/report/rep-303', {
    iqBaseUrl: 'https://iq-prod.mybank.internal:8443/iq'
  });
  assert.equal(p3.kind, 'http-iq');
  assert.equal(p3.candidateUrls[0], 'https://iq-prod.mybank.internal:8443/iq/api/v2/applications/core-api/reports/rep-303/raw');

  // 4. Explicit --iq-url overrides host from CSV link when workstation reaches IQ via a different internal gateway
  const p4 = parseSonatypeIqRef('http://iq-internal/ui/links/application/core-api/report/rep-404', {
    iqBaseUrl: 'https://iq-gateway.corp.internal:8070'
  });
  assert.equal(p4.candidateUrls[0], 'https://iq-gateway.corp.internal:8070/api/v2/applications/core-api/reports/rep-404/raw');
});
