import test from 'node:test';
import assert from 'node:assert/strict';

import {
  applyValidatedFieldMapping,
  buildPayloadSchemaAdaptationPacket,
  extractAdaptiveRegistryItems,
  extractAdaptiveRemediationVersions,
  isPlausiblePackageVersion,
  normalizeFieldKey,
  safeJsonParse,
  safeNormalizeCollection
} from '../lib/payload-adapter.mjs';
import {
  extractCveDetailsFromIqReport,
  extractIqRemediationVersions,
  normalizeIqReportComponents
} from '../lib/sonatype-iq.mjs';
import {
  parseMavenMetadataXml,
  parseNpmRegistryMetadata,
  parsePypiRegistryMetadata,
  queryNexusAvailableVersions,
  resetMultiNexusOriginHealth
} from '../lib/nexus-registry.mjs';
import {
  lookupKevAndEpss,
  parseGhsaAdvisory,
  parseNvdAdvisory,
  parseOsvAdvisory
} from '../lib/advisory-lookup.mjs';
import { parseCiCsv } from '../lib/csv-intake.mjs';
import { normalizeScaInput } from '../lib/sca-normalizer.mjs';
import {
  extractIqExportRows,
  parseSimpleCsv
} from '../../packages/foss-remediator-opencode-kit/.opencode/skills/foss-remediator/scripts/lite-triage.mjs';

test('payload-adapter enforces strict version sanity and zero false positives across trap fields (dates, CVSS, hashes, runtime/schema versions, [object Object])', () => {
  assert.equal(normalizeFieldKey('suggestedVersionChange'), 'suggested_version_change');
  assert.equal(normalizeFieldKey('HTTPStatusCode'), 'http_status_code');
  assert.equal(isPlausiblePackageVersion('1.12.0'), true);
  assert.equal(isPlausiblePackageVersion('2.13.4.2'), true);
  assert.equal(isPlausiblePackageVersion('3.0.0-RC1'), true);
  assert.equal(isPlausiblePackageVersion('2.0rc1'), true);
  assert.equal(isPlausiblePackageVersion('2024-01-15'), false);
  assert.equal(isPlausiblePackageVersion('2026-12-26T12:00:00Z'), false);
  assert.equal(isPlausiblePackageVersion('CVE-2022-42889'), false);
  assert.equal(isPlausiblePackageVersion('GHSA-abcd-1234-efgh'), false);
  assert.equal(isPlausiblePackageVersion('a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6'), false);
  assert.equal(isPlausiblePackageVersion('[object Object]'), false);
  assert.equal(isPlausiblePackageVersion({ identifier: '1.12.0' }), false);
  assert.equal(isPlausiblePackageVersion('managed'), false);

  assert.equal(safeJsonParse('<html><body>502 Bad Gateway</body></html>').ok, false);
  assert.equal(safeJsonParse('\uFEFF{"ok":true}').data.ok, true);

  // Bounded structural walk must find unseen renamed remediation field while ignoring ALL distractors
  const driftedComp = {
    installedVersion: '1.9',
    previousVersion: '1.8',
    cvss: 9.8,
    specVersion: '1.6',
    apiVersion: '2.1',
    javaVersion: '21.0.2',
    updatedAt: '2026-12-26',
    sha256: '0123456789abcdef0123456789abcdef',
    remediationAdvice: {
      safeCandidate: {
        is_golden: true,
        targetArtifact: {
          semver: '1.12.0'
        }
      },
      downgradeTrap: {
        semver: '1.7.0'
      }
    }
  };
  const adapted = extractAdaptiveRemediationVersions(driftedComp, { installedVersion: '1.9' });
  assert.equal(adapted.adapted, true);
  assert.equal(adapted.suggestedVersionChange, '1.12.0');
  assert.equal(adapted.suggestedVersionChangeIsGolden, true);
  assert.deepEqual(adapted.candidates, ['1.12.0']); // Excluded 1.7.0 (<= 1.9), 9.8, 1.6, 2.1, 21.0.2, 1.8!
});

test('Sonatype IQ parser adapts to drifted envelopes, snake_case fields, unseen nested remediation schemas, and malformed sibling entries (core + standalone kit)', () => {
  // Future IQ v3xx-like payload wrapped in { data: { evaluation: { entries: [...] } } } with malformed siblings
  const driftedIqPayload = {
    data: {
      evaluation: {
        entries: [
          null,
          'corrupt-string-entry',
          { brokenNoFields: true },
          {
            component_identifier: {
              format: 'maven',
              coordinates: { group_id: 'org.apache.commons', artifact_id: 'commons-text', version: '1.9' }
            },
            package_url: 'pkg:maven/org.apache.commons/commons-text@1.9',
            java_version: '17.0.9',
            security_data: {
              security_issues: [
                {
                  source: 'cve',
                  reference: 'CVE-2022-42889',
                  severity: 9.8,
                  threatCategory: 'critical'
                }
              ]
            },
            upgradePlan: {
              recommendedTarget: {
                is_golden: true,
                artifactSemver: '1.12.0'
              }
            }
          }
        ]
      }
    }
  };

  const comps = normalizeIqReportComponents(driftedIqPayload);
  assert.equal(comps.length, 2); // Skipped null & string without throwing!

  const detail = extractCveDetailsFromIqReport(driftedIqPayload, { cveId: 'CVE-2022-42889' });
  assert.equal(detail.found, true);
  assert.equal(detail.packageKey, 'org.apache.commons:commons-text');
  assert.equal(detail.installedVersion, '1.9');
  assert.equal(detail.suggestedVersionChange, '1.12.0');
  assert.equal(detail.iqMinFixVersion, '1.12.0');
  assert.equal(detail.recommendedVersions.schemaAdapted, true);
  assert.equal(detail.recommendedVersions.suggestedVersionChangeIsGolden, true);

  // Standalone kit parity on the exact same drifted payload
  const kitRows = extractIqExportRows(driftedIqPayload);
  assert.equal(kitRows.length, 1);
  assert.equal(kitRows[0].cveId, 'CVE-2022-42889');
  assert.equal(kitRows[0].packageKey, 'org.apache.commons:commons-text');
  assert.equal(kitRows[0].iqSuggestedVersionChange, '1.12.0');
  assert.equal(kitRows[0].iqMinFixVersion, '1.12.0');

  // Verify snake_case standard IQ remediation fields work directly in Tier 2
  const snakeRem = extractIqRemediationVersions({
    component_identifier: { coordinates: { version: '1.9' } },
    remediation_data: {
      suggested_version_change: {
        type: 'recommended_non_breaking',
        is_golden: true,
        data: { component_identifier: { coordinates: { version: '1.11.0' } } }
      }
    }
  });
  assert.equal(snakeRem.suggestedVersionChange, '1.11.0');
  assert.equal(snakeRem.suggestedVersionChangeIsGolden, true);
});

test('Nexus, Artifactory, PyPI PEP 691, npm array, NuGet Registration Index & HTML error pages adapt fault-tolerantly without crashing triage', async () => {
  resetMultiNexusOriginHealth();

  // 1. Drifted Nexus/Artifactory JSON with renamed keys, nested version fields, quarantine flags, and malformed item
  const driftedReg = extractAdaptiveRegistryItems({
    data: {
      results: [
        null,
        { maven2: { version: '1.12.0' }, firewallStatus: 'ALLOWED', lastUpdated: '2026-02-01T00:00:00Z' },
        { coordinates: { version: '1.13.0' }, isQuarantined: true },
        { uri: '/1.11.0', folder: true },
        { version: 'not-a-version-garbage' }
      ],
      nextPageToken: 'tok-2'
    }
  });
  assert.deepEqual(driftedReg.availableVersions, ['1.11.0', '1.12.0']);
  assert.deepEqual(driftedReg.quarantinedVersions, ['1.13.0']);
  assert.equal(driftedReg.versionTimestamps['1.12.0'], '2026-02-01T00:00:00Z');
  assert.equal(driftedReg.continuationToken, 'tok-2');
  assert.equal(driftedReg.adapted, true);

  // 2. HTML 200 proxy error page on REST search gracefully falls through to maven-metadata.xml (`<release>`)
  const mockFetch = async (url) => {
    if (url.includes('/service/rest/v1/search')) {
      return { ok: true, status: 200, text: async () => '<!DOCTYPE html><html><body>SSO Login</body></html>' };
    }
    if (url.endsWith('/maven-metadata.xml')) {
      return {
        ok: true,
        status: 200,
        text: async () => '<metadata><versioning><release>1.12.0</release><versions><version>1.10.0</version></versions></versioning></metadata>'
      };
    }
    return { ok: false, status: 404, text: async () => '' };
  };
  const liveMaven = await queryNexusAvailableVersions({
    ecosystem: 'java-maven',
    packageKey: 'org.apache.commons:commons-text',
    nexusUrl: 'https://nexus-variance.corp.internal/repository/maven-public',
    fetchImpl: mockFetch,
    useOriginHealthCircuit: false
  });
  assert.equal(liveMaven.queried, true);
  assert.deepEqual(liveMaven.availableVersions, ['1.10.0', '1.12.0']);

  // 3. Protocol variance: PyPI PEP 691 JSON, npm array versions + dist-tags, Maven `<latest>`/`<release>`
  assert.deepEqual(parseMavenMetadataXml('<metadata><versioning><latest>2.2</latest><release>2.1</release></versioning></metadata>'), ['2.1', '2.2']);
  const npmArr = parseNpmRegistryMetadata({ versions: ['4.17.20', { version: '4.17.21' }], 'dist-tags': { latest: '4.17.22' } });
  assert.deepEqual(npmArr.versions, ['4.17.20', '4.17.21', '4.17.22']);
  const pep691 = parsePypiRegistryMetadata({
    meta: { 'api-version': '1.0' },
    files: [
      { filename: 'requests-2.32.3-py3-none-any.whl', 'upload-time': '2025-05-01T10:00:00Z' },
      { filename: 'requests-2.31.0.tar.gz', upload_time: '2024-05-01T10:00:00Z' }
    ]
  });
  assert.deepEqual(pep691.versions, ['2.31.0', '2.32.3']);
  assert.equal(pep691.versionTimestamps['2.32.3'], '2025-05-01T10:00:00Z');

  // 4. NuGet v3 Registration Index shape (`items[].items[].catalogEntry.version`)
  const nugetRes = await queryNexusAvailableVersions({
    ecosystem: 'dotnet-nuget',
    packageKey: 'Newtonsoft.Json',
    nexusUrl: 'https://nuget-variance.corp.internal',
    fetchImpl: async (url) => {
      if (url.includes('/v3-flatcontainer/')) {
        return {
          ok: true,
          status: 200,
          text: async () =>
            JSON.stringify({
              items: [{ items: [{ catalogEntry: { version: '13.0.1' } }, { catalogEntry: { version: '13.0.3' } }] }]
            })
        };
      }
      return { ok: false, status: 404, text: async () => '' };
    },
    useOriginHealthCircuit: false
  });
  assert.equal(nugetRes.queried, true);
  assert.deepEqual(nugetRes.availableVersions, ['13.0.1', '13.0.3']);
});

test('Top-5 External Advisory parsers handle GHSA object first_patched_version, NVD CVSS 4.0 & legacy v1, OSV vulns[] envelope, and drifted KEV/EPSS schemas', async () => {
  // 1. GHSA GraphQL/REST object `first_patched_version: { identifier: "1.12.0" }` (must NEVER coerce to "[object Object]")
  const ghsa = parseGhsaAdvisory(
    {
      data: {
        advisories: [
          {
            cveId: 'CVE-2022-42889',
            severity: 'CRITICAL',
            cvss_severities: { cvss_v3: { score: 9.8 } },
            vulnerabilities: {
              nodes: [
                {
                  package: { ecosystem: 'MAVEN', name: 'org.apache.commons:commons-text' },
                  firstPatchedVersion: { identifier: '1.10.0' },
                  patched_versions: '>= 1.12.0'
                }
              ]
            }
          }
        ]
      }
    },
    { ecosystem: 'java-maven', packageKey: 'org.apache.commons:commons-text' }
  );
  assert.equal(ghsa.cveId, 'CVE-2022-42889');
  assert.equal(ghsa.cvss, 9.8);
  assert.deepEqual(ghsa.fixedVersions, ['1.10.0', '1.12.0']);

  // 2. NVD v2.1 CVSS 4.0 + snake_case cpe_match + multi-CVE lookup
  const nvdV4 = parseNvdAdvisory(
    {
      vulnerabilities: [
        { cve: { id: 'CVE-2020-0001' } },
        {
          cve: {
            id: 'CVE-2024-99999',
            descriptions: [{ lang: 'en', value: 'Test CVSS 4.0 advisory' }],
            metrics: { cvssMetricV40: [{ cvssData: { baseScore: 9.3, baseSeverity: 'CRITICAL' } }] },
            configurations: [{ nodes: [{ cpe_match: [{ vulnerable: true, version_end_excluding: '3.4.5' }] }] }]
          }
        }
      ]
    },
    { cveId: 'CVE-2024-99999' }
  );
  assert.equal(nvdV4.cveId, 'CVE-2024-99999');
  assert.equal(nvdV4.cvss, 9.3);
  assert.equal(nvdV4.severity, 'CRITICAL');
  assert.deepEqual(nvdV4.fixedVersions, ['3.4.5']);

  // 3. Legacy NVD v1 `result.CVE_Items`
  const nvdV1 = parseNvdAdvisory({
    result: {
      CVE_Items: [
        {
          cve: {
            CVE_data_meta: { ID: 'CVE-2021-44228' },
            description: { description_data: [{ lang: 'en', value: 'Log4Shell' }] }
          },
          configurations: { nodes: [{ cpe_match: [{ vulnerable: true, versionEndExcluding: '2.17.1' }] }] },
          impact: { baseMetricV3: { cvssV3: { baseScore: 10.0, baseSeverity: 'CRITICAL' } } }
        }
      ]
    }
  });
  assert.equal(nvdV1.cveId, 'CVE-2021-44228');
  assert.equal(nvdV1.cvss, 10.0);
  assert.deepEqual(nvdV1.fixedVersions, ['2.17.1']);

  // 4. OSV `/v1/query` `{ vulns: [...] }` with `database_specific.fixed_versions` & alias resolution
  const osv = parseOsvAdvisory(
    {
      vulns: [
        {
          id: 'GHSA-599f-7c49-w659',
          aliases: ['CVE-2022-42889'],
          affected: [
            {
              package: { ecosystem: 'Maven', name: 'org.apache.commons:commons-text' },
              database_specific: { fixed_versions: ['1.10.0'] }
            }
          ]
        }
      ]
    },
    { ecosystem: 'java-maven', packageKey: 'org.apache.commons:commons-text' }
  );
  assert.equal(osv.cveId, 'CVE-2022-42889');
  assert.deepEqual(osv.fixedVersions, ['1.10.0']);

  // 5. Drifted KEV (`cve_id`) & EPSS (`scores[].epss_score`) responses
  const threat = await lookupKevAndEpss('CVE-2022-42889', {
    allowNetwork: true,
    cache: new Map(),
    fetchImpl: async (url) => {
      if (url.includes('epss')) {
        return { ok: true, status: 200, text: async () => JSON.stringify({ scores: [{ epss_score: '0.94', epss_percentile: '0.99' }] }) };
      }
      return { ok: true, status: 200, text: async () => JSON.stringify({ catalog: [{ cve_id: 'CVE-2022-42889' }] }) };
    }
  });
  assert.equal(threat.kev, true);
  assert.equal(threat.epss, 0.94);
});

test('CSV/TSV/semicolon + camelCase headers, SCA normalizer per-record isolation, and Tier-4 secret-redacted schema-adaptation packet + verbatim mapping validation work cleanly', () => {
  // 1. Semicolon CSV with camelCase headers (both core `parseCiCsv` & standalone `parseSimpleCsv`)
  const semiCsv = [
    'repoUrl;cveId;packageKey;installedVersion;suggestedVersionChange;sonatypeIqReport',
    'https://git.corp/org/app;CVE-2022-42889;org.apache.commons:commons-text;1.9;1.12.0;https://iq.corp/ui/links/application/app/report/r1'
  ].join('\n');
  const coreParsed = parseCiCsv(semiCsv);
  assert.equal(coreParsed.rows.length, 1);
  assert.equal(coreParsed.rows[0].fixedVersion, '1.12.0');
  assert.equal(coreParsed.rows[0].sonatypeIqReport, 'https://iq.corp/ui/links/application/app/report/r1');

  const kitParsed = parseSimpleCsv(semiCsv);
  assert.equal(kitParsed.length, 1);
  assert.deepEqual(kitParsed[0].internalFixedVersions, ['1.12.0']);

  // 2. Tab-delimited TSV with camelCase headers
  const tsv = [
    'repoUrl\tcveId\tpackageKey\tinstalledVersion\trecommendedVersion',
    'https://git.corp/org/app\tCVE-2022-1471\torg.yaml:snakeyaml\t1.33\t2.2'
  ].join('\n');
  assert.equal(parseCiCsv(tsv).rows[0].fixedVersion, '2.2');
  assert.deepEqual(parseSimpleCsv(tsv)[0].internalFixedVersions, ['2.2']);

  // 3. `normalizeScaInput` handles envelope + snake_case + object fixedVersion + null/corrupt rows + date garbage
  const norm = normalizeScaInput({
    payload: [
      null,
      { broken: true },
      {
        cve_id: 'CVE-2022-42889',
        package_name: 'org.apache.commons:commons-text',
        current_version: '1.9',
        fixed_versions: [{ identifier: '1.10.0' }, '2026-12-26', '[object Object]'],
        suggested_version_change: '1.12.0'
      }
    ]
  });
  assert.equal(norm.length, 1);
  assert.equal(norm[0].cveId, 'CVE-2022-42889');
  assert.equal(norm[0].installedVersion, '1.9');
  assert.deepEqual(norm[0].fixedVersions.sort(), ['1.10.0', '1.12.0']);

  // 4. Per-record isolation helper never aborts valid items when one item throws
  const col = safeNormalizeCollection([1, 'boom', 3], (x) => {
    if (x === 'boom') throw new Error('bad row');
    return x * 10;
  });
  assert.deepEqual(col.items, [10, 30]);
  assert.equal(col.skippedCount, 1);
  assert.equal(col.warnings.length, 1);

  // 5. Tier-4 secret-redacted `buildPayloadSchemaAdaptationPacket` + verbatim anti-hallucination `applyValidatedFieldMapping`
  const mysteryApiPayload = {
    authorization: 'Bearer super-secret-token-xyz',
    apiKey: 'sk-live-secret',
    body: {
      records: [
        {
          vulnRef: 'CVE-2022-42889',
          artifactCoord: 'org.apache.commons:commons-text',
          installedVersion: '1.9',
          customPlan: { targetRelease: '1.12.0' }
        }
      ]
    }
  };
  const packet = buildPayloadSchemaAdaptationPacket(mysteryApiPayload, {
    sourceName: 'enterprise-sca-v9',
    apiUrl: 'https://sca.corp.internal/api/v9/scan?token=secret123'
  });
  const packetStr = JSON.stringify(packet);
  assert.equal(packetStr.includes('super-secret-token-xyz'), false);
  assert.equal(packetStr.includes('sk-live-secret'), false);
  assert.equal(packetStr.includes('secret123'), false);
  assert.ok(packetStr.includes('<REDACTED_SECRET>'));
  assert.ok(JSON.stringify(packet.skeleton).length <= 2048);

  const mapped = applyValidatedFieldMapping(mysteryApiPayload, {
    cvePath: 'body.records[].vulnRef',
    packageKeyPath: 'body.records[].artifactCoord',
    installedVersionPath: 'body.records[].installedVersion',
    suggestedVersionPaths: ['body.records[].customPlan.targetRelease', 'body.records[].installedVersion']
  });
  assert.equal(mapped.valid, true);
  assert.deepEqual(mapped.accepted.cveIds, ['CVE-2022-42889']);
  assert.deepEqual(mapped.accepted.packageKeys, ['org.apache.commons:commons-text']);
  assert.deepEqual(mapped.accepted.installedVersions, ['1.9']);
  // `installedVersion` path MUST be rejected by negative-path guard; only `1.12.0` accepted!
  assert.deepEqual(mapped.accepted.suggestedVersions, ['1.12.0']);
  assert.ok(mapped.rejected.some((r) => r.includes('Blocked unsafe negative path')));
});
