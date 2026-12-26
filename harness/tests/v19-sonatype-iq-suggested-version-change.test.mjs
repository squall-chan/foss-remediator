import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { parseCiCsv } from '../lib/csv-intake.mjs';
import {
  enrichCsvRowsWithSonatypeIq,
  enrichIqReportWithRemediationApi,
  extractCveDetailsFromIqReport,
  extractIqRemediationVersions,
  extractVersionFromIqChangeItem,
  fetchSonatypeIqReport,
  queryIqComponentRemediation,
  summarizeSonatypeIqReport
} from '../lib/sonatype-iq.mjs';
import { extractAllCvesFromIqReport } from '../lib/sonatype-iq-scanner.mjs';
import { normalizeScaInput } from '../lib/sca-normalizer.mjs';
import { runParallelPortfolio } from '../lib/portfolio-orchestrator.mjs';
import {
  extractIqExportRows,
  extractScaRowsFromJson,
  parseSimpleCsv
} from '../../packages/foss-remediator-opencode-kit/.opencode/skills/foss-remediator/scripts/lite-triage.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '../..');

test('extractIqRemediationVersions handles official singular suggestedVersionChange, data.componentIdentifier (no .component), and recommended-non-breaking-with-dependencies (Golden)', () => {
  // Real Sonatype IQ Server ApiSuggestedVersionChangeOptionDTO / Developer Priorities response shape:
  // `remediation.suggestedVersionChange.data.componentIdentifier.coordinates.version` (NO `.component` wrapper!)
  const iqComp = {
    hash: 'abc1234',
    packageUrl: 'pkg:maven/org.apache.commons/commons-text@1.9?type=jar',
    componentIdentifier: {
      format: 'maven',
      coordinates: { groupId: 'org.apache.commons', artifactId: 'commons-text', version: '1.9', extension: 'jar' }
    },
    securityData: {
      securityIssues: [
        {
          source: 'cve',
          reference: 'CVE-2022-42889',
          severity: 9.8,
          threatCategory: 'critical'
        }
      ]
    },
    remediation: {
      suggestedVersionChange: {
        type: 'recommended-non-breaking-with-dependencies',
        isGolden: true,
        data: {
          componentIdentifier: {
            format: 'maven',
            coordinates: { groupId: 'org.apache.commons', artifactId: 'commons-text', version: '1.12.0', extension: 'jar' }
          }
        }
      },
      versionChanges: [
        {
          type: 'recommended-non-breaking',
          isGolden: true,
          data: {
            componentIdentifier: {
              format: 'maven',
              coordinates: { groupId: 'org.apache.commons', artifactId: 'commons-text', version: '1.11.0', extension: 'jar' }
            }
          }
        },
        {
          type: 'next-no-violations-dependencies',
          data: {
            componentIdentifier: {
              format: 'maven',
              coordinates: { groupId: 'org.apache.commons', artifactId: 'commons-text', version: '1.12.0', extension: 'jar' }
            }
          }
        }
      ]
    }
  };

  const rem = extractIqRemediationVersions(iqComp);
  assert.equal(rem.suggestedVersionChange, '1.12.0');
  assert.equal(rem.suggestedVersionChangeType, 'recommended-non-breaking-with-dependencies');
  assert.equal(rem.suggestedVersionChangeIsGolden, true);
  assert.equal(rem.recommendedNonBreakingWithDependencies, '1.12.0');
  assert.equal(rem.recommendedNonBreaking, '1.11.0');
  assert.equal(rem.nextNoViolationsWithDependencies, '1.12.0');
  assert.equal(rem.minSameMajorFixVersion, '1.11.0');
  assert.equal(rem.minFixVersion, '1.11.0');
  assert.deepEqual(rem.allCandidates, ['1.11.0', '1.12.0']);

  // Also verify Bulk Remediation DTO shape (`remediationData.versionChanges[].component.coordinates.version`, NO `.componentIdentifier`)
  const bulkDto = {
    component: {
      packageUrl: 'pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.13.3?type=jar',
      coordinates: { groupId: 'com.fasterxml.jackson.core', artifactId: 'jackson-databind', version: '2.13.3' }
    },
    remediationData: {
      versionChanges: [
        {
          type: 'next-non-failing',
          component: {
            coordinates: { groupId: 'com.fasterxml.jackson.core', artifactId: 'jackson-databind', version: '2.13.4.2' }
          }
        },
        {
          type: 'next-no-violations',
          component: {
            packageUrl: 'pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.15.4?type=jar',
            coordinates: { groupId: 'com.fasterxml.jackson.core', artifactId: 'jackson-databind', version: '2.15.4' }
          }
        }
      ]
    }
  };
  assert.equal(extractVersionFromIqChangeItem(bulkDto.remediationData.versionChanges[0]), '2.13.4.2');
  const bulkRem = extractIqRemediationVersions(bulkDto, null, { installedVersion: '2.13.3' });
  assert.equal(bulkRem.nextNonFailing, '2.13.4.2');
  assert.equal(bulkRem.nextNoViolations, '2.15.4');
  assert.equal(bulkRem.suggestedVersionChange, '2.15.4');
  assert.equal(bulkRem.minSameMajorFixVersion, '2.13.4.2');
  assert.deepEqual(bulkRem.allCandidates, ['2.13.4.2', '2.15.4']);
});

test('live HTTP /raw + /policy (WITHOUT embedded remediation) automatically fetches Suggested Version Change via Bulk / Single Remediation API (including packageUrl -> componentIdentifier retry) and preserves /policy policyData.policyViolations even when /raw has violations: []', async () => {
  const seenRequests = [];

  // Authentic Sonatype IQ Server `/raw` report: NO `remediation` block, empty `violations: []`!
  const REAL_RAW = {
    reportTitle: 'build',
    components: [
      {
        hash: 'sha1-ct-19',
        packageUrl: 'pkg:maven/org.apache.commons/commons-text@1.9',
        componentIdentifier: {
          format: 'maven',
          coordinates: { groupId: 'org.apache.commons', artifactId: 'commons-text', version: '1.9', extension: 'jar' }
        },
        violations: [], // Previously caused `c.violations || pol.violations` to DROP /policy violations!
        securityData: {
          securityIssues: [
            {
              source: 'cve',
              reference: 'CVE-2022-42889',
              severity: 9.8,
              threatCategory: 'critical',
              cwe: 'CWE-94'
            }
          ]
        }
      },
      {
        hash: 'sha1-sy-133',
        packageUrl: 'pkg:maven/org.yaml/snakeyaml@1.33',
        componentIdentifier: {
          format: 'maven',
          coordinates: { groupId: 'org.yaml', artifactId: 'snakeyaml', version: '1.33', extension: 'jar' }
        },
        violations: [],
        securityData: {
          securityIssues: [
            {
              source: 'cve',
              reference: 'CVE-2022-1471',
              severity: 9.8,
              threatCategory: 'critical',
              cwe: 'CWE-502'
            }
          ]
        }
      }
    ]
  };

  // Authentic Sonatype IQ Server `/policy` report: carries `application.id` (internalId!) and `policyData.policyViolations`!
  const REAL_POLICY = {
    application: {
      id: 'internal-app-uuid-42',
      publicId: 'hk-remittance-service',
      name: 'HK Remittance Service'
    },
    components: [
      {
        hash: 'sha1-ct-19',
        packageUrl: 'pkg:maven/org.apache.commons/commons-text@1.9?type=jar',
        policyData: {
          policyViolations: [
            {
              policyName: 'Security-Critical',
              threatLevel: 10,
              policyThreatCategory: 'SECURITY',
              waived: false,
              constraintViolations: [
                {
                  constraintName: 'Critical Security Vulnerability',
                  reasons: [
                    {
                      reason: 'Found security vulnerability CVE-2022-42889 with severity >= 9 (9.8)',
                      reference: { value: 'CVE-2022-42889', type: 'SECURITY_VULNERABILITY_REFID' }
                    }
                  ]
                }
              ]
            }
          ]
        }
      }
    ]
  };

  const mockFetch = async (url, init = {}) => {
    const method = init.method || 'GET';
    const body = init.body ? JSON.parse(init.body) : null;
    seenRequests.push({ method, url, body });

    if (url.endsWith('/raw')) {
      return { ok: true, status: 200, headers: new Map([['content-type', 'application/json']]), text: async () => JSON.stringify(REAL_RAW) };
    }
    if (url.endsWith('/policy')) {
      return { ok: true, status: 200, headers: new Map([['content-type', 'application/json']]), text: async () => JSON.stringify(REAL_POLICY) };
    }
    // Bulk remediation returns remediation ONLY for commons-text via `remediationData.versionChanges[].component.coordinates.version`,
    // and empty for snakeyaml (forcing per-component fallback!).
    if (url.includes('/api/v2/components/remediation/application/internal-app-uuid-42/bulk')) {
      return {
        ok: true,
        status: 200,
        headers: new Map([['content-type', 'application/json']]),
        text: async () =>
          JSON.stringify({
            remediations: [
              {
                component: {
                  packageUrl: 'pkg:maven/org.apache.commons/commons-text@1.9?type=jar',
                  coordinates: { groupId: 'org.apache.commons', artifactId: 'commons-text', version: '1.9' }
                },
                remediationData: {
                  versionChanges: [
                    {
                      type: 'recommended-non-breaking-with-dependencies',
                      isGolden: true,
                      component: {
                        coordinates: { groupId: 'org.apache.commons', artifactId: 'commons-text', version: '1.12.0' }
                      }
                    }
                  ]
                }
              },
              {
                component: { packageUrl: 'pkg:maven/org.yaml/snakeyaml@1.33' },
                remediationData: { versionChanges: [] }
              }
            ]
          })
      };
    }
    // Single-component remediation for snakeyaml:
    // Simulate IQ Server rejecting bare `packageUrl` without `?type=jar` (400) and succeeding on `{ componentIdentifier }` retry!
    if (url.includes('/api/v2/components/remediation/application/internal-app-uuid-42?')) {
      if (body?.packageUrl) {
        return { ok: false, status: 400, headers: new Map(), text: async () => 'Missing packageUrl qualifier' };
      }
      if (body?.componentIdentifier?.coordinates?.artifactId === 'snakeyaml') {
        return {
          ok: true,
          status: 200,
          headers: new Map([['content-type', 'application/json']]),
          text: async () =>
            JSON.stringify({
              remediation: {
                suggestedVersionChange: {
                  type: 'next-no-violations',
                  data: {
                    componentIdentifier: {
                      format: 'maven',
                      coordinates: { groupId: 'org.yaml', artifactId: 'snakeyaml', version: '2.2', extension: 'jar' }
                    }
                  }
                },
                versionChanges: [
                  {
                    type: 'next-no-violations',
                    data: {
                      component: {
                        componentIdentifier: {
                          format: 'maven',
                          coordinates: { groupId: 'org.yaml', artifactId: 'snakeyaml', version: '2.2', extension: 'jar' }
                        }
                      }
                    }
                  }
                ]
              }
            })
        };
      }
    }
    return { ok: false, status: 404, headers: new Map(), text: async () => '' };
  };

  const iqUrl = 'https://iq.corp.internal/ui/links/application/hk-remittance-service/report/rpt-live-01';
  const rows = [
    { repoUrl: 'https://github.corp.internal/org/app', cveId: 'CVE-2022-42889', sonatypeIqReport: iqUrl },
    { repoUrl: 'https://github.corp.internal/org/app', cveId: 'CVE-2022-1471', sonatypeIqReport: iqUrl }
  ];

  const { rows: enriched, iqSummary } = await enrichCsvRowsWithSonatypeIq(rows, {
    fetchImpl: mockFetch,
    env: { SONATYPE_IQ_USER: 'bot', SONATYPE_IQ_PASSWORD: 'pw' }
  });

  assert.equal(iqSummary.reportsLoaded, 1);
  assert.equal(iqSummary.cvesEnriched, 2);

  // Used `application.id` directly from `/policy` (no extra `/api/v2/applications?publicId=...` call needed!)
  assert.equal(seenRequests.some((r) => r.url.includes('/api/v2/applications?publicId=')), false);
  assert.ok(seenRequests.some((r) => r.url.includes('/components/remediation/application/internal-app-uuid-42/bulk')));
  // Verified packageUrl -> componentIdentifier retry succeeded for snakeyaml
  assert.ok(seenRequests.some((r) => r.body?.componentIdentifier?.coordinates?.artifactId === 'snakeyaml'));

  const commons = enriched.find((r) => r.cveId === 'CVE-2022-42889');
  assert.equal(commons.iqSuggestedVersionChange, '1.12.0');
  assert.equal(commons.iqMinFixVersion, '1.12.0');
  assert.equal(commons.iqMinSameMajorFixVersion, '1.12.0');
  assert.ok(commons.fixedVersions.includes('1.12.0'));
  // `/policy` `policyData.policyViolations` preserved despite `/raw` having `"violations": []`!
  assert.equal(commons.iqDetail.policyViolations.length, 1);
  assert.equal(commons.iqDetail.policyViolations[0].policyName, 'Security-Critical');

  const snakeyaml = enriched.find((r) => r.cveId === 'CVE-2022-1471');
  assert.equal(snakeyaml.iqSuggestedVersionChange, '2.2');
  assert.equal(snakeyaml.iqMinFixVersion, '2.2');
  assert.ok(snakeyaml.fixedVersions.includes('2.2'));

  // Also check `enrichIqReportWithRemediationApi` directly (used by CLI/MCP `iq-query`)
  const fetchedDirect = await fetchSonatypeIqReport(iqUrl, { fetchImpl: mockFetch, env: { SONATYPE_IQ_USER: 'bot', SONATYPE_IQ_PASSWORD: 'pw' } });
  await enrichIqReportWithRemediationApi(fetchedDirect, { fetchImpl: mockFetch, env: { SONATYPE_IQ_USER: 'bot', SONATYPE_IQ_PASSWORD: 'pw' } });
  const detailDirect = extractCveDetailsFromIqReport(fetchedDirect.data, { cveId: 'CVE-2022-42889', reportUrl: iqUrl });
  assert.equal(detailDirect.suggestedVersionChange, '1.12.0');
  const summaryDirect = summarizeSonatypeIqReport(fetchedDirect.data, { reportUrl: iqUrl });
  assert.equal(summaryDirect.findings.find((c) => c.cveId === 'CVE-2022-42889')?.suggestedVersionChange, '1.12.0');
  assert.equal(summaryDirect.findings.find((c) => c.cveId === 'CVE-2022-1471')?.suggestedVersionChange, '2.2');
});

test('queryIqComponentRemediation falls back to Developer Priorities API (?includeRemediation=true) when Remediation API returns 404/empty, and standalone Developer Priorities JSON + /policy-only JSON + saved HTML report + customData.remediation + CSV aliases all extract Suggested Version Change', async () => {
  // 1. Developer Priorities API live fallback
  const prioPayload = {
    priorities: {
      results: [
        {
          hash: 'sha1-log4j',
          packageUrl: 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1',
          componentIdentifier: {
            format: 'maven',
            coordinates: { groupId: 'org.apache.logging.log4j', artifactId: 'log4j-core', version: '2.14.1' }
          },
          securityIssues: [{ reference: 'CVE-2021-44228', severity: 10.0, threatCategory: 'critical' }],
          remediation: {
            suggestedVersionChange: {
              type: 'recommended-non-breaking',
              isGolden: true,
              data: {
                componentIdentifier: {
                  format: 'maven',
                  coordinates: { groupId: 'org.apache.logging.log4j', artifactId: 'log4j-core', version: '2.17.1' }
                }
              }
            }
          }
        }
      ]
    }
  };

  const prioFetch = async (url) => {
    if (url.includes('/api/v2/applications?publicId=')) {
      return { ok: true, status: 200, headers: new Map(), text: async () => JSON.stringify({ applications: [{ id: 'app-id-99' }] }) };
    }
    if (url.includes('/components/remediation/')) {
      return { ok: false, status: 404, headers: new Map(), text: async () => 'Not Found' };
    }
    if (url.includes('/api/v2/developer/priorities/app/billing-api?includeRemediation=true')) {
      return { ok: true, status: 200, headers: new Map(), text: async () => JSON.stringify(prioPayload) };
    }
    return { ok: false, status: 404, headers: new Map(), text: async () => '' };
  };

  const remMap = await queryIqComponentRemediation({
    iqServerUrl: 'https://iq-legacy.corp.internal',
    applicationId: 'billing-api',
    components: [
      {
        packageUrl: 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1',
        installedVersion: '2.14.1'
      }
    ],
    fetchImpl: prioFetch
  });
  const hit = remMap.get('pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1');
  assert.ok(hit);
  assert.equal(hit.suggestedVersionChange, '2.17.1');
  assert.equal(hit.minSameMajorFixVersion, '2.17.1');

  // 2. Standalone Developer Priorities JSON file parsing (core harness + standalone opencode-kit)
  const corePrioRows = extractAllCvesFromIqReport(prioPayload, { repoUrl: 'https://git.corp/billing', applicationId: 'billing-api' });
  assert.equal(corePrioRows.length, 1);
  assert.equal(corePrioRows[0].cveId, 'CVE-2021-44228');
  assert.equal(corePrioRows[0].iqSuggestedVersionChange, '2.17.1');
  assert.equal(corePrioRows[0].iqMinFixVersion, '2.17.1');

  const kitPrioRows = extractScaRowsFromJson(prioPayload);
  assert.equal(kitPrioRows.length, 1);
  assert.equal(kitPrioRows[0].cveId, 'CVE-2021-44228');
  assert.equal(kitPrioRows[0].iqSuggestedVersionChange, '2.17.1');
  assert.equal(kitPrioRows[0].iqMinFixVersion, '2.17.1');

  // 3. `/policy`-only JSON (NO `securityData`, only `policyData.policyViolations` + prose suggestion)
  const policyOnly = {
    components: [
      {
        packageUrl: 'pkg:maven/org.apache.commons/commons-text@1.9',
        componentIdentifier: {
          format: 'maven',
          coordinates: { groupId: 'org.apache.commons', artifactId: 'commons-text', version: '1.9' }
        },
        policyData: {
          policyViolations: [
            {
              policyName: 'Security-Critical',
              threatLevel: 10,
              constraintViolations: [
                {
                  reasons: [
                    {
                      reason: 'Found CVE-2022-42889; Suggested Version Change: 1.10.0',
                      reference: { value: 'CVE-2022-42889', type: 'SECURITY_VULNERABILITY_REFID' }
                    }
                  ]
                }
              ]
            }
          ]
        }
      }
    ]
  };
  const policyDetail = extractCveDetailsFromIqReport(policyOnly, { cveId: 'CVE-2022-42889' });
  assert.equal(policyDetail.found, true);
  assert.equal(policyDetail.suggestedVersionChange, '1.10.0');
  assert.equal(policyDetail.iqMinFixVersion, '1.10.0');

  const kitPolicyRows = extractIqExportRows(policyOnly);
  assert.equal(kitPolicyRows.length, 1);
  assert.equal(kitPolicyRows[0].iqMinFixVersion, '1.10.0');

  // 4. Saved Sonatype IQ HTML report export with embedded JSON & `customData.remediation`
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-iq-html-'));
  const htmlPath = path.join(tmpDir, 'iq-report.html');
  const embedded = {
    components: [
      {
        packageUrl: 'pkg:maven/org.apache.commons/commons-text@1.9',
        componentIdentifier: {
          format: 'maven',
          coordinates: { groupId: 'org.apache.commons', artifactId: 'commons-text', version: '1.9' }
        },
        securityData: {
          securityIssues: [
            {
              reference: 'CVE-2022-42889',
              severity: 9.8,
              customData: { remediation: 'Upgrade from 1.9 to 1.10.0 or later to resolve Text4Shell.' }
            }
          ]
        }
      }
    ]
  };
  fs.writeFileSync(
    htmlPath,
    `<!doctype html><html><body><script>window.reportData = ${JSON.stringify(embedded)};</script></body></html>`,
    'utf8'
  );
  const fetchedHtml = await fetchSonatypeIqReport(htmlPath);
  assert.equal(fetchedHtml.loaded, true);
  const htmlDetail = extractCveDetailsFromIqReport(fetchedHtml.data, { cveId: 'CVE-2022-42889' });
  assert.equal(htmlDetail.found, true);
  assert.equal(htmlDetail.suggestedVersionChange, '1.10.0');
  assert.equal(htmlDetail.iqMinFixVersion, '1.10.0');

  // 5. CSV exports with "Suggested Version Change" header (core `parseCiCsv` + standalone `parseSimpleCsv`)
  const iqCsv = [
    'repo_url,cve_id,package_key,installed_version,Suggested Version Change',
    'https://github.corp/org/svc,CVE-2022-42889,org.apache.commons:commons-text,1.9,1.12.0'
  ].join('\n');
  const parsedCore = parseCiCsv(iqCsv);
  assert.equal(parsedCore.rows[0].fixedVersion, '1.12.0');
  const parsedKit = parseSimpleCsv(iqCsv);
  assert.deepEqual(parsedKit[0].internalFixedVersions, ['1.12.0']);

  // 6. `normalizeScaInput` collects `suggestedVersionChange` & `recommendedNonBreaking` into `finding.fixedVersions`
  const [norm] = normalizeScaInput([
    {
      cveId: 'CVE-2022-42889',
      packageKey: 'org.apache.commons:commons-text',
      installedVersion: '1.9',
      iqDetail: {
        found: true,
        suggestedVersionChange: '1.12.0',
        recommendedVersions: {
          suggestedVersionChange: '1.12.0',
          recommendedNonBreaking: '1.11.0',
          allCandidates: []
        }
      }
    }
  ]);
  assert.ok(norm.fixedVersions.includes('1.12.0'));
  assert.ok(norm.fixedVersions.includes('1.11.0'));
});

test('end-to-end portfolio run uses singular suggestedVersionChange (data.componentIdentifier shape) to route commons-text minor upgrade into Tier-1 Quick Wins', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-iq-svc-e2e-'));
  const iqJsonPath = path.join(tmpDir, 'iq-suggested-version-change.json');
  const iqPayload = {
    reportHtmlUrl: 'https://iq.corp.internal/ui/links/application/hk-remittance-service/report/rpt-svc-01',
    components: [
      {
        hash: 'sha1-ct-svc',
        packageUrl: 'pkg:maven/org.apache.commons/commons-text@1.9',
        componentIdentifier: {
          format: 'maven',
          coordinates: { groupId: 'org.apache.commons', artifactId: 'commons-text', version: '1.9' }
        },
        securityData: {
          securityIssues: [
            {
              source: 'cve',
              reference: 'CVE-2022-42889',
              severity: 9.8,
              threatCategory: 'critical'
            }
          ]
        },
        remediation: {
          suggestedVersionChange: {
            type: 'recommended-non-breaking-with-dependencies',
            isGolden: true,
            data: {
              componentIdentifier: {
                format: 'maven',
                coordinates: { groupId: 'org.apache.commons', artifactId: 'commons-text', version: '1.12.0' }
              }
            }
          }
        }
      }
    ]
  };
  fs.writeFileSync(iqJsonPath, JSON.stringify(iqPayload, null, 2), 'utf8');

  const iqUrl = 'https://iq.corp.internal/ui/links/application/hk-remittance-service/report/rpt-svc-01';
  const csvPath = path.join(tmpDir, 'intake.csv');
  fs.writeFileSync(
    csvPath,
    [
      'github_url,cve_id,app_name,sonatype_iq_report',
      `https://github.corp.internal/payments/hk-remittance-service,CVE-2022-42889,hk-remittance-service,${iqUrl}`
    ].join('\n'),
    'utf8'
  );

  const run = await runParallelPortfolio({
    csvPath,
    repoMap: {
      'https://github.corp.internal/payments/hk-remittance-service': path.join(ROOT, 'examples', 'java-springboot-remittance')
    },
    iqReportMap: { [iqUrl]: iqJsonPath },
    workRoot: path.join(tmpDir, 'work'),
    outDir: path.join(tmpDir, 'out'),
    concurrency: 1,
    runId: 'iq-svc-e2e-1',
    referenceDate: '2026-12-14'
  });

  assert.equal(run.metrics.totalCves, 1);
  assert.equal(run.metrics.clearedTotal, 1);
  const app = run.metrics.apps[0];
  const deepDivePath = path.join(path.dirname(app.reviewReportPath), 'CVE-2022-42889', 'DEEP_DIVE.md');
  const deepDiveMd = fs.readFileSync(deepDivePath, 'utf8');
  assert.match(deepDiveMd, /Sonatype IQ Suggested Version Change/);
  assert.match(deepDiveMd, /1\.12\.0/);
  assert.match(deepDiveMd, /Golden Version/);
});
