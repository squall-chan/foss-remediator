import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { parseCiCsv } from '../lib/csv-intake.mjs';
import {
  enrichCsvRowsWithSonatypeIq,
  extractCveDetailsFromIqReport,
  fetchSonatypeIqReport,
  parseSonatypeIqRef
} from '../lib/sonatype-iq.mjs';
import { runParallelPortfolio } from '../lib/portfolio-orchestrator.mjs';
import { validateMarkdownFormat } from '../lib/markdown-lint.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '../..');

const SAMPLE_IQ_RAW = {
  reportHtmlUrl: 'https://iq.hkbank.internal/ui/links/application/hk-remittance-service/report/rpt-9988',
  components: [
    {
      hash: 'sha1-snakeyaml',
      packageUrl: 'pkg:maven/org.yaml/snakeyaml@1.33',
      componentIdentifier: {
        format: 'maven',
        coordinates: { groupId: 'org.yaml', artifactId: 'snakeyaml', version: '1.33' }
      },
      pathnames: ['BOOT-INF/lib/snakeyaml-1.33.jar'],
      dependencyData: {
        directDependency: true,
        parentComponentPurls: []
      },
      securityData: {
        securityIssues: [
          {
            source: 'cve',
            reference: 'CVE-2022-1471',
            severity: 9.8,
            threatCategory: 'critical',
            cwe: 'CWE-502',
            cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
            url: 'https://nvd.nist.gov/vuln/detail/CVE-2022-1471'
          }
        ]
      },
      remediation: {
        versionChanges: [
          {
            type: 'next-no-violations',
            data: {
              component: {
                packageUrl: 'pkg:maven/org.yaml/snakeyaml@2.2',
                componentIdentifier: {
                  format: 'maven',
                  coordinates: { groupId: 'org.yaml', artifactId: 'snakeyaml', version: '2.2' }
                }
              }
            }
          }
        ]
      }
    },
    {
      hash: 'sha1-commonstext',
      packageUrl: 'pkg:maven/org.apache.commons/commons-text@1.9',
      componentIdentifier: {
        format: 'maven',
        coordinates: { groupId: 'org.apache.commons', artifactId: 'commons-text', version: '1.9' }
      },
      pathnames: ['BOOT-INF/lib/commons-text-1.9.jar'],
      dependencyData: { directDependency: false, parentComponentPurls: ['pkg:maven/com.hkbank/remittance@1.0.0'] },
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
      },
      remediation: {
        versionChanges: [
          {
            type: 'next-no-violations',
            data: {
              component: {
                componentIdentifier: {
                  format: 'maven',
                  coordinates: { groupId: 'org.apache.commons', artifactId: 'commons-text', version: '1.12.0' }
                }
              }
            }
          }
        ]
      }
    }
  ]
};

const SAMPLE_IQ_POLICY = {
  components: [
    {
      hash: 'sha1-snakeyaml',
      packageUrl: 'pkg:maven/org.yaml/snakeyaml@1.33',
      violations: [
        {
          policyName: 'Security-Critical',
          policyThreatLevel: 10,
          policyThreatCategory: 'SECURITY',
          waived: false,
          grandfathered: false,
          constraints: [
            {
              conditions: [
                {
                  conditionSummary: 'Security Vulnerability Severity >= 9',
                  conditionReason: 'Found security vulnerability CVE-2022-1471 with severity >= 9 (9.8)'
                }
              ]
            }
          ]
        }
      ]
    }
  ]
};

test('parseCiCsv recognizes sonatype_iq_report column aliases and parseSonatypeIqRef derives Nexus IQ REST API endpoints', () => {
  const csv = [
    'github_url,cve_id,sonatypeiq_report',
    'https://github.hkbank.internal/payments/hk-remittance-service,CVE-2022-1471,https://iq.hkbank.internal/ui/links/application/hk-remittance-service/report/rpt-9988',
    'https://github.hkbank.internal/payments/hk-remittance-service,CVE-2022-42889,https://iq.hkbank.internal/assets/index.html#/applicationReport/hk-remittance-service/rpt-9988'
  ].join('\n');

  const { rows } = parseCiCsv(csv);
  assert.equal(rows.length, 2);
  assert.equal(
    rows[0].sonatypeIqReport,
    'https://iq.hkbank.internal/ui/links/application/hk-remittance-service/report/rpt-9988'
  );

  const p1 = parseSonatypeIqRef(rows[0].sonatypeIqReport);
  assert.equal(p1.kind, 'http-iq');
  assert.equal(p1.appPublicId, 'hk-remittance-service');
  assert.equal(p1.reportId, 'rpt-9988');
  assert.equal(
    p1.candidateUrls[0],
    'https://iq.hkbank.internal/api/v2/applications/hk-remittance-service/reports/rpt-9988/raw'
  );
  assert.equal(
    p1.candidateUrls[1],
    'https://iq.hkbank.internal/api/v2/applications/hk-remittance-service/reports/rpt-9988/policy'
  );

  const p2 = parseSonatypeIqRef(rows[1].sonatypeIqReport);
  assert.equal(p2.appPublicId, 'hk-remittance-service');
  assert.equal(p2.reportId, 'rpt-9988');
});

test('enrichCsvRowsWithSonatypeIq deduplicates HTTP calls per report, merges /raw + /policy, and sends Basic auth from env', async () => {
  const seenCalls = [];
  const mockFetch = async (url, init) => {
    seenCalls.push({ url, auth: init.headers.Authorization });
    if (url.endsWith('/raw')) {
      return {
        ok: true,
        status: 200,
        headers: new Map([['content-type', 'application/json']]),
        text: async () => JSON.stringify(SAMPLE_IQ_RAW)
      };
    }
    if (url.endsWith('/policy')) {
      return {
        ok: true,
        status: 200,
        headers: new Map([['content-type', 'application/json']]),
        text: async () => JSON.stringify(SAMPLE_IQ_POLICY)
      };
    }
    return { ok: false, status: 404, headers: new Map(), text: async () => '' };
  };

  const iqUrl = 'https://iq.hkbank.internal/ui/links/application/hk-remittance-service/report/rpt-9988';
  const rows = [
    { repoUrl: 'https://github.hkbank.internal/payments/hk-remittance-service', cveId: 'CVE-2022-1471', sonatypeIqReport: iqUrl },
    { repoUrl: 'https://github.hkbank.internal/payments/hk-remittance-service', cveId: 'CVE-2022-42889', sonatypeIqReport: iqUrl }
  ];

  const { rows: enriched, iqSummary } = await enrichCsvRowsWithSonatypeIq(rows, {
    fetchImpl: mockFetch,
    env: { SONATYPE_IQ_USER: 'ci-user', SONATYPE_IQ_PASSWORD: 'secret-token' }
  });

  // Deduplicated: only 2 API calls (/raw and /policy) for 2 CSV rows referencing the same IQ report
  assert.equal(seenCalls.length, 2);
  assert.ok(seenCalls[0].auth.startsWith('Basic '));
  assert.equal(iqSummary.reportsReferenced, 1);
  assert.equal(iqSummary.reportsLoaded, 1);
  assert.equal(iqSummary.cvesEnriched, 2);

  const snakeyaml = enriched[0];
  assert.equal(snakeyaml.packageKey, 'org.yaml:snakeyaml');
  assert.equal(snakeyaml.installedVersion, '1.33');
  assert.equal(snakeyaml.severity, 'CRITICAL');
  assert.equal(snakeyaml.cvss, 9.8);
  assert.equal(snakeyaml.iqDetail.directDependency, true);
  assert.equal(snakeyaml.iqDetail.cwe, 'CWE-502');
  assert.equal(snakeyaml.iqDetail.recommendedVersions.nextNoViolations, '2.2');
  assert.equal(snakeyaml.iqDetail.policyViolations.length, 1);
  assert.equal(snakeyaml.iqDetail.policyViolations[0].policyName, 'Security-Critical');
  assert.equal(snakeyaml.iqDetail.policyViolations[0].threatLevel, 10);

  // Also test graceful fallback on 401 unauthorized
  const unauthRes = await fetchSonatypeIqReport(iqUrl, {
    fetchImpl: async () => ({ ok: false, status: 401, headers: new Map(), text: async () => 'Unauthorized' })
  });
  assert.equal(unauthRes.loaded, false);
  assert.match(unauthRes.warning, /HTTP 401/);
});

test('portfolio-run and CLI iq-query enrich CSV rows from Sonatype IQ report and embed IQ details in DEEP_DIVE.md and HUMAN_REVIEW_REPORT.md', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'foss-iq-e2e-'));
  const iqJsonPath = path.join(tmpDir, 'hk-remittance-iq.json');
  const mergedIq = {
    ...SAMPLE_IQ_RAW,
    components: SAMPLE_IQ_RAW.components.map((c) =>
      c.hash === 'sha1-snakeyaml' ? { ...c, violations: SAMPLE_IQ_POLICY.components[0].violations } : c
    )
  };
  fs.writeFileSync(iqJsonPath, JSON.stringify(mergedIq, null, 2), 'utf8');

  // Verify standalone CLI `iq-query` command
  const cliOut = JSON.parse(
    execFileSync(
      process.execPath,
      [path.join(ROOT, 'harness', 'cli.mjs'), 'iq-query', '--report', iqJsonPath, '--cve', 'CVE-2022-1471'],
      { encoding: 'utf8' }
    )
  );
  assert.equal(cliOut.loaded, true);
  assert.equal(cliOut.found, true);
  assert.equal(cliOut.cwe, 'CWE-502');
  assert.equal(cliOut.recommendedVersions.nextNoViolations, '2.2');

  // Verify end-to-end portfolio run using CSV with sonatype_iq_report URL mapped via iqReportMap
  const iqUrl = 'https://iq.hkbank.internal/ui/links/application/hk-remittance-service/report/rpt-9988';
  const csvPath = path.join(tmpDir, 'iq-portfolio.csv');
  fs.writeFileSync(
    csvPath,
    [
      'github_url,cve_id,app_name,sonatype_iq_report',
      `https://github.hkbank.internal/payments/hk-remittance-service,CVE-2022-42889,hk-remittance-service,${iqUrl}`,
      `https://github.hkbank.internal/payments/hk-remittance-service,CVE-2022-1471,hk-remittance-service,${iqUrl}`
    ].join('\n'),
    'utf8'
  );

  const run = await runParallelPortfolio({
    csvPath,
    repoMap: {
      'https://github.hkbank.internal/payments/hk-remittance-service': path.join(ROOT, 'examples', 'java-springboot-remittance')
    },
    iqReportMap: { [iqUrl]: iqJsonPath },
    workRoot: path.join(tmpDir, 'work'),
    outDir: path.join(tmpDir, 'out'),
    concurrency: 2,
    runId: 'iq-e2e-1',
    referenceDate: '2026-12-14'
  });

  assert.equal(run.metrics.totalCves, 2);
  assert.equal(run.metrics.clearedTotal, 1); // CVE-2022-42889 minor upgrade
  assert.equal(run.metrics.remainingByCriticality.CRITICAL, 1); // CVE-2022-1471 major upgrade

  const app = run.metrics.apps[0];
  const reviewMd = fs.readFileSync(app.reviewReportPath, 'utf8');
  assert.match(reviewMd, /\[Sonatype IQ\]\(https:\/\/iq\.hkbank\.internal\/ui\/links\/application\/hk-remittance-service\/report\/rpt-9988\)/);
  assert.equal(validateMarkdownFormat(reviewMd).valid, true);

  const deepDivePath = path.join(path.dirname(app.reviewReportPath), 'CVE-2022-1471', 'DEEP_DIVE.md');
  const deepDiveMd = fs.readFileSync(deepDivePath, 'utf8');
  assert.match(deepDiveMd, /## Sonatype IQ Intelligence/);
  assert.match(deepDiveMd, /Security-Critical/);
  assert.match(deepDiveMd, /CWE-502/);
  assert.match(deepDiveMd, /Direct dependency/);
  assert.equal(validateMarkdownFormat(deepDiveMd).valid, true);

  const portfolioCsv = fs.readFileSync(run.outputs.csvPath, 'utf8');
  assert.match(portfolioCsv, /sonatype_iq_report/);
  assert.match(portfolioCsv, /rpt-9988/);
});
