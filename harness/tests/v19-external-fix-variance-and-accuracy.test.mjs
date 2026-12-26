import test from 'node:test';
import assert from 'node:assert/strict';

import { lookupReliableCveFix } from '../lib/advisory-lookup.mjs';
import {
  finalizeExternalFixWithAllNexusDoubleCheck,
  queryExternalPublicRegistryFix,
  reconcileFixWithNexus,
  verifyVersionAcrossAllInternalNexus
} from '../lib/nexus-registry.mjs';
import { runLiteTriage } from '../../packages/foss-remediator-opencode-kit/.opencode/skills/foss-remediator/scripts/lite-triage.mjs';

test('lookupReliableCveFix falls back to OSV POST /v1/query when GET /v1/vulns/CVE-... returns 404 (GHSA-primary advisory) and sends User-Agent to GHSA / handles HTML error pages', async () => {
  const seen = [];
  const mockFetch = async (url, init = {}) => {
    seen.push({ method: init.method || 'GET', url, headers: init.headers || {} });
    // Real OSV.dev behavior: CVE-2025-88888 is indexed under GHSA-xxxx-yyyy-zzzz, so GET /v1/vulns/CVE-... returns 404!
    if (url.includes('/v1/vulns/CVE-2025-88888')) {
      return { ok: false, status: 404, text: async () => 'Not Found' };
    }
    if (url === 'https://api.osv.dev/v1/query' && init.method === 'POST') {
      const body = JSON.parse(init.body);
      assert.equal(body.package.ecosystem, 'Maven');
      assert.equal(body.package.name, 'com.acme:crypto-lib');
      assert.equal(body.version, '1.4.0');
      return {
        ok: true,
        status: 200,
        text: async () =>
          JSON.stringify({
            vulns: [
              {
                id: 'GHSA-xxxx-yyyy-zzzz',
                aliases: ['CVE-2025-88888'],
                summary: 'GHSA-primary advisory resolved via OSV /v1/query',
                affected: [
                  {
                    package: { ecosystem: 'Maven', name: 'com.acme:crypto-lib' },
                    ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '1.0.0' }, { fixed: '1.5.2' }] }]
                  }
                ]
              }
            ]
          })
      };
    }
    return { ok: false, status: 404, text: async () => '' };
  };

  const res = await lookupReliableCveFix('CVE-2025-88888', {
    packageKey: 'com.acme:crypto-lib',
    ecosystem: 'java-maven',
    installedVersion: '1.4.0',
    allowNetwork: true,
    fetchImpl: mockFetch,
    cache: new Map()
  });
  assert.equal(res.status, 'EXTERNAL_SOURCE_VERIFIED');
  assert.deepEqual(res.fixedVersions, ['1.5.2']);
  assert.ok(seen.some((s) => s.url === 'https://api.osv.dev/v1/query' && s.method === 'POST'));

  // Test GHSA direct fallback with User-Agent header + HTML proxy page fault tolerance on OSV/NVD
  const seenGhsa = [];
  const ghsaFetch = async (url, init = {}) => {
    seenGhsa.push({ url, ua: init.headers?.['User-Agent'] });
    if (url.includes('osv.dev') || url.includes('nvd.nist.gov')) {
      // Simulate corporate proxy returning HTML 200 error page (must NOT crash!)
      return { ok: true, status: 200, text: async () => '<html><body>Rate Limited</body></html>' };
    }
    if (url.includes('api.github.com/advisories/GHSA-1111-2222-3333')) {
      assert.ok(init.headers?.['User-Agent'], 'GitHub API requires User-Agent header');
      return {
        ok: true,
        status: 200,
        text: async () =>
          JSON.stringify({
            ghsa_id: 'GHSA-1111-2222-3333',
            cve_id: 'CVE-2025-77777',
            severity: 'high',
            vulnerabilities: [
              {
                package: { ecosystem: 'npm', name: 'demo-pkg' },
                first_patched_version: { identifier: '2.3.1' }
              }
            ]
          })
      };
    }
    return { ok: false, status: 404, text: async () => '' };
  };

  const ghsaRes = await lookupReliableCveFix('GHSA-1111-2222-3333', {
    packageKey: 'demo-pkg',
    ecosystem: 'node-npm',
    installedVersion: '2.1.0',
    allowNetwork: true,
    fetchImpl: ghsaFetch,
    cache: new Map()
  });
  assert.equal(ghsaRes.status, 'EXTERNAL_SOURCE_VERIFIED');
  assert.deepEqual(ghsaRes.fixedVersions, ['2.3.1']);
  assert.ok(seenGhsa.some((s) => s.url.includes('/advisories/GHSA-1111-2222-3333') && Boolean(s.ua)));
});

test('queryExternalPublicRegistryFix NEVER emits a still-vulnerable same-major version (< minFixFloor), honors GR-009 EOL, and falls back to Maven Central Solr Search API', async () => {
  // Scenario: snakeyaml 1.33 -> CVE fixed ONLY in 2.0+; 1.34 exists on Maven Central but is STILL VULNERABLE (< 2.0)!
  const mockFetch = async (url, init = {}) => {
    if (url.endsWith('/maven-metadata.xml')) {
      return { ok: false, status: 404, text: async () => 'Not Found' };
    }
    if (url.includes('search.maven.org/solrsearch/select')) {
      assert.ok(init.headers?.['User-Agent']);
      return {
        ok: true,
        status: 200,
        text: async () =>
          JSON.stringify({
            response: {
              docs: [
                { v: '1.33', timestamp: 1660000000000 },
                { v: '1.34', timestamp: 1670000000000 }, // STILL VULNERABLE (< 2.0)!
                { v: '2.0', timestamp: 1680000000000 },
                { v: '2.3', timestamp: 1710000000000 }
              ]
            }
          })
      };
    }
    return { ok: false, status: 404, text: async () => '' };
  };

  const pub = await queryExternalPublicRegistryFix({
    ecosystem: 'java-maven',
    packageKey: 'org.yaml:snakeyaml',
    installedVersion: '1.33',
    minFixFloor: '2.0',
    allowNetwork: true,
    fetchImpl: mockFetch,
    referenceDate: '2026-06-01'
  });
  assert.equal(pub.queried, true);
  assert.equal(pub.source, 'public-registry(maven-central-solr)');
  // CRITICAL ACCURACY CHECK: 1.34 (< 2.0) MUST NOT be emitted as externalLatestMinorVersion!
  assert.equal(pub.externalLatestMinorVersion, null);
  assert.equal(pub.externalMinorPackageUrl, null);
  assert.equal(pub.externalLatestMajorVersion, '2.3');
  assert.equal(pub.externalFixVersion, '2.3');
  assert.equal(pub.externalMajorPackageUrl, 'https://central.sonatype.com/artifact/org.yaml/snakeyaml/2.3');

  // Verify GR-009 EOL filtering on external versions: reject 2.x (imminent EOL) in favor of supported 3.2.0
  const eolCatalog = {
    packages: {
      'com.vendor:eol-lib': {
        lines: {
          '2': { eolDate: '2026-06-15', status: 'eol' },
          '3': { eolDate: '2028-12-31', status: 'supported' }
        }
      }
    }
  };
  const pubEol = await queryExternalPublicRegistryFix({
    ecosystem: 'java-maven',
    packageKey: 'com.vendor:eol-lib',
    installedVersion: '2.0.0',
    minFixFloor: '2.1.0',
    minEolMonths: 3,
    referenceDate: '2026-06-01',
    eolCatalog,
    allowNetwork: true,
    fetchImpl: async () => ({
      ok: true,
      status: 200,
      text: async () => '<metadata><versioning><versions><version>2.1.0</version><version>2.9.0</version><version>3.2.0</version></versions></versioning></metadata>'
    })
  });
  assert.equal(pubEol.externalLatestMinorVersion, '2.1.0'); // fallbackIsSameMajor minFixFloor (no EOL-safe 2.x existed)
  assert.equal(pubEol.externalFixVersion, '3.2.0'); // Preferred EOL-safe 3.2.0 over EOL 2.9.0!
  assert.equal(pubEol.externalLatestMajorVersion, '3.2.0');
});

test('reconcileFixWithNexus higher-major expansion matches major 3 when advisory floor is major 2, and verifyVersionAcrossAllInternalNexus handles scoped npm packument fallback & HTML errors', async () => {
  // Advisory fixes at 2.0, internal Nexus carries 3.1.0 (major 3 >= 2.0) — must match 3.1.0 instead of falsely failing!
  const rec = reconcileFixWithNexus({
    ecosystem: 'java-maven',
    packageKey: 'com.vendor:jump-lib',
    installedVersion: '1.5.0',
    reliableFixedVersions: ['2.0.0'],
    nexusInfo: {
      queried: true,
      availableVersions: ['1.5.0', '3.1.0'],
      quarantinedVersions: [],
      configuredRegistries: ['https://nexus.internal'],
      checkedRegistries: ['https://nexus.internal'],
      unreachableRegistries: [],
      allInternalRegistriesVerified: true
    },
    referenceDate: '2026-06-01'
  });
  assert.equal(rec.selectedVersion, '3.1.0');
  assert.equal(rec.upgradeKind, 'MAJOR');

  // Major-only external fix (minSameMajorFixFloor === null, advisoryMinRequirement === '2.0.0') still queries public registry cleanly!
  const recMiss = reconcileFixWithNexus({
    ecosystem: 'java-maven',
    packageKey: 'com.vendor:major-ext',
    installedVersion: '1.5.0',
    reliableFixedVersions: ['2.0.0'],
    internalFixedVersions: ['2.0.0'],
    nexusInfo: {
      queried: true,
      availableVersions: ['1.5.0'],
      quarantinedVersions: ['2.0.0'],
      configuredRegistries: ['https://nexus.internal'],
      checkedRegistries: ['https://nexus.internal'],
      unreachableRegistries: [],
      allInternalRegistriesVerified: true
    },
    referenceDate: '2026-06-01'
  });
  const fin = await finalizeExternalFixWithAllNexusDoubleCheck({
    reconciliation: recMiss,
    ecosystem: 'java-maven',
    packageKey: 'com.vendor:major-ext',
    installedVersion: '1.5.0',
    iqMinFixVersion: '2.0.0',
    nexusInfo: {
      queried: true,
      availableVersions: ['1.5.0'],
      quarantinedVersions: ['2.0.0'],
      configuredRegistries: ['https://nexus.internal'],
      checkedRegistries: ['https://nexus.internal'],
      unreachableRegistries: [],
      allInternalRegistriesVerified: true
    },
    nexusUrls: ['https://nexus.internal'],
    allowExternalNetwork: true,
    referenceDate: '2026-06-01',
    fetchImpl: async (url) => {
      if (url.includes('repo1.maven.org')) {
        return {
          ok: true,
          status: 200,
          text: async () => '<metadata><versioning><versions><version>1.6.0</version><version>2.0.0</version><version>2.4.1</version></versions></versioning></metadata>'
        };
      }
      return { ok: false, status: 404, text: async () => '' };
    }
  });
  assert.equal(fin.externalFixRecordOnly, true);
  assert.equal(fin.externalLatestMinorVersion, null); // 1.6.0 is < 2.0.0 (vulnerable) -> MUST be null!
  assert.equal(fin.externalLatestMajorVersion, '2.4.1');
  assert.equal(fin.externalTierCategory, 'EXTERNAL_TRACK_D_MAJOR');

  // Scoped npm exact probe falls back cleanly from `/@scope/pkg/1.2.3` (404) to packument `/%40scope%2Fpkg`
  const probe = await verifyVersionAcrossAllInternalNexus({
    ecosystem: 'node-npm',
    packageKey: '@corp/ui-kit',
    version: '1.2.3',
    nexusUrls: ['https://npm-scoped.internal'],
    useOriginHealthCircuit: false,
    fetchImpl: async (url) => {
      if (url.includes('/service/rest/v1/search')) {
        return { ok: true, status: 200, text: async () => '<html><body>Not Nexus 3</body></html>' };
      }
      if (url.endsWith('/@corp/ui-kit/1.2.3')) {
        return { ok: false, status: 404, text: async () => 'Not Found' };
      }
      if (url.endsWith('/%40corp%2Fui-kit')) {
        return { ok: true, status: 200, text: async () => JSON.stringify({ versions: { '1.2.3': {} } }) };
      }
      return { ok: false, status: 404, text: async () => '' };
    }
  });
  assert.equal(probe.foundInInternal, true);
  assert.equal(probe.foundVersion, '1.2.3');
});

test('standalone lite-triage resolves external fixes via OSV /v1/query -> NVD -> GHSA -> public Maven Central while honoring stricter iqMinFixVersion', async () => {
  const mockFetch = async (url, init = {}) => {
    if (url.includes('nexus.internal')) {
      // Internal Nexus only has vulnerable 1.9.0
      if (url.endsWith('/maven-metadata.xml')) {
        return { ok: true, status: 200, text: async () => '<metadata><versioning><versions><version>1.9.0</version></versions></versioning></metadata>' };
      }
      return { ok: false, status: 404, text: async () => '' };
    }
    if (url.includes('api.osv.dev/v1/vulns/CVE-2025-99999')) {
      return { ok: false, status: 404, text: async () => '' };
    }
    if (url === 'https://api.osv.dev/v1/query' && init.method === 'POST') {
      return {
        ok: true,
        status: 200,
        text: async () =>
          JSON.stringify({
            vulns: [
              {
                id: 'GHSA-lite-9999-test',
                aliases: ['CVE-2025-99999'],
                affected: [
                  {
                    package: { ecosystem: 'Maven', name: 'com.acme:demo-sdk' },
                    ranges: [{ events: [{ introduced: '0' }, { fixed: '0.9.5' }, { fixed: '1.10.0' }] }]
                  }
                ]
              }
            ]
          })
      };
    }
    if (url.includes('repo1.maven.org/maven2/com/acme/demo-sdk/maven-metadata.xml')) {
      return {
        ok: true,
        status: 200,
        text: async () =>
          '<metadata><versioning><versions><version>1.9.0</version><version>1.10.0</version><version>1.12.0</version><version>2.1.0</version></versions></versioning></metadata>'
      };
    }
    return { ok: false, status: 404, text: async () => '' };
  };

  const out = await runLiteTriage({
    rows: [
      {
        cveId: 'CVE-2025-99999',
        packageKey: 'com.acme:demo-sdk',
        installedVersion: '1.9.0',
        iqMinFixVersion: '1.11.0', // Stricter than OSV's 1.10.0!
        internalFixedVersions: ['1.11.0'],
        severity: 'CRITICAL'
      }
    ],
    ecosystem: 'java-maven',
    nexusUrls: ['https://nexus.internal/repository/maven-public'],
    enforceEol: false,
    fetchImpl: mockFetch
  });

  assert.equal(out.findings.length, 1);
  const f = out.findings[0];
  assert.equal(f.selectedVersion, null);
  assert.equal(f.externalFixRecordOnly, true);
  // Must resolve BOTH latest qualifying external minor (1.12.0 >= 1.11.0) AND external major (2.1.0) from public Maven Central!
  assert.equal(f.externalLatestMinorVersion, '1.12.0');
  assert.equal(f.externalLatestMajorVersion, '2.1.0');
  assert.equal(f.externalMinorPackageUrl, 'https://central.sonatype.com/artifact/com.acme/demo-sdk/1.12.0');
  assert.equal(f.externalMajorPackageUrl, 'https://central.sonatype.com/artifact/com.acme/demo-sdk/2.1.0');
  assert.equal(f.externalTierCategory, 'EXTERNAL_QUICK_WIN');
});
