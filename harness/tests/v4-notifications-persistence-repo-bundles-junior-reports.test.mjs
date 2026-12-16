import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { runDailyCyberOrgScan } from '../lib/cyber-core.mjs';
import { openCyberLedger } from '../lib/ledger-store.mjs';
import { validateMarkdownFormat } from '../lib/markdown-lint.mjs';
import { detectWebhookFormat, formatNotificationPayload } from '../lib/notifier.mjs';
import { runParallelPortfolio } from '../lib/portfolio-orchestrator.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '../..');

function mkTmp(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function writeJavaService(dir) {
  fs.mkdirSync(path.join(dir, 'src', 'main', 'java', 'com', 'hkbank', 'pay'), { recursive: true });
  fs.writeFileSync(
    path.join(dir, 'pom.xml'),
    `<?xml version="1.0" encoding="UTF-8"?>
<project>
  <groupId>com.hkbank</groupId>
  <artifactId>remit-svc</artifactId>
  <version>1.0.0</version>
  <dependencies>
    <dependency>
      <groupId>org.apache.commons</groupId>
      <artifactId>commons-text</artifactId>
      <version>1.9</version>
    </dependency>
    <dependency>
      <groupId>org.yaml</groupId>
      <artifactId>snakeyaml</artifactId>
      <version>1.33</version>
    </dependency>
    <dependency>
      <groupId>commons-httpclient</groupId>
      <artifactId>commons-httpclient</artifactId>
      <version>3.1</version>
    </dependency>
  </dependencies>
</project>`,
    'utf8'
  );
  fs.writeFileSync(
    path.join(dir, 'src', 'main', 'java', 'com', 'hkbank', 'pay', 'PaymentController.java'),
    `package com.hkbank.pay;
import org.apache.commons.text.StringSubstitutor;
import org.yaml.snakeyaml.Yaml;
import org.apache.commons.httpclient.HttpClient;
public class PaymentController {
  public Object handle(String body) {
    String s = StringSubstitutor.createInterpolator().replace(body);
    Object parsed = new Yaml().load(s);
    HttpClient hc = new HttpClient();
    return parsed + hc.toString();
  }
}
`,
    'utf8'
  );
}

function writeReactApp(dir) {
  fs.mkdirSync(path.join(dir, 'src'), { recursive: true });
  fs.writeFileSync(
    path.join(dir, 'package.json'),
    JSON.stringify(
      {
        name: 'portal-react',
        version: '1.0.0',
        dependencies: { react: '18.2.0', axios: '1.6.0' }
      },
      null,
      2
    ),
    'utf8'
  );
  fs.writeFileSync(
    path.join(dir, 'src', 'api.js'),
    `import axios from 'axios';\nexport async function fetchRates() { return axios.get('/api/rates'); }\n`,
    'utf8'
  );
}

test('npr-1: Zero-polling push notifications (Feishu/Slack/Teams/JSON), atomic run-status.json, events.ndjson, and RUN_COMPLETE.json sentinel', async () => {
  assert.equal(detectWebhookFormat('https://open.feishu.cn/open-apis/bot/v2/hook/abc'), 'feishu');
  assert.equal(detectWebhookFormat('https://hooks.slack.com/services/T00/B00/XXX'), 'slack');
  assert.equal(detectWebhookFormat('https://outlook.webhook.office.com/webhookb2/abc'), 'teams');
  assert.equal(detectWebhookFormat('https://ops.hkbank.internal/hooks/cyber'), 'json');

  const feishuPayload = formatNotificationPayload({ eventType: 'RUN_COMPLETE', title: 'Done', message: 'All green' }, 'feishu');
  assert.equal(feishuPayload.msg_type, 'interactive');

  const tmp = mkTmp('foss-npr-notify-');
  const dataDir = path.join(tmp, 'ledger');
  const appDirs = {};
  const apps = [];
  const repoMap = {};
  const iqEvalMap = {};
  for (const id of ['svc-1', 'svc-2', 'svc-3', 'svc-4']) {
    const dir = path.join(tmp, id);
    writeJavaService(dir);
    appDirs[id] = dir;
    const url = `https://git.hkbank.internal/payments/${id}.git`;
    apps.push({ git_repo_url: url, application_id: id, org_unit: 'Payments' });
    repoMap[url] = dir;
    iqEvalMap[id] = { components: [] };
  }

  const deliveredPayloads = [];
  const mockWebhookFetch = async (_url, init) => {
    deliveredPayloads.push(JSON.parse(init.body));
    return { ok: true, status: 200, headers: { get: () => 'application/json' }, text: async () => '{"ok":true}' };
  };

  const res = await runDailyCyberOrgScan({
    apps,
    repoMap,
    iqEvalMap,
    dataDir,
    workRoot: path.join(tmp, 'work'),
    snapshotDate: '2026-12-17',
    runId: 'notify-run-1',
    offline: true,
    concurrency: 1,
    notifyWebhookUrl: 'https://open.feishu.cn/open-apis/bot/v2/hook/demo',
    notifyFetchImpl: mockWebhookFetch,
    heartbeatIntervalMs: 0, // Zero terminal polling spam
    baselineProbe: async () => ({ passed: true, exitCode: 0, output: 'ok' }),
    postBuildProbe: async () => ({ passed: true, exitCode: 0, output: 'ok' })
  });

  // Verify automatic push webhooks fired for RUN_START, progress milestones, and RUN_COMPLETE without any polling!
  assert.equal(res.notifierStats.webhookConfigured, true);
  assert.equal(res.notifierStats.webhookFormat, 'feishu');
  const eventTypes = res.notifierStats.deliveries.map((d) => d.eventType);
  assert.ok(eventTypes.includes('RUN_START'), 'Must push RUN_START');
  assert.ok(eventTypes.includes('MILESTONE_25') || eventTypes.includes('MILESTONE_50'), 'Must push mid-run progress milestone(s)');
  assert.ok(eventTypes.includes('RUN_COMPLETE'), 'Must push RUN_COMPLETE');
  assert.ok(deliveredPayloads.every((p) => p.msg_type === 'interactive'), 'Auto-detected Feishu card payload format');

  // Verify atomic run-status.json, events.ndjson, and RUN_COMPLETE.json completion sentinel exist
  assert.ok(fs.existsSync(res.paths.runStatusPath));
  assert.ok(fs.existsSync(res.paths.eventsNdjsonPath));
  assert.ok(fs.existsSync(res.paths.completionSentinelPath));
  assert.ok(fs.existsSync(path.join(dataDir, 'latest', 'RUN_COMPLETE.json')));

  const statusDoc = JSON.parse(fs.readFileSync(res.paths.runStatusPath, 'utf8'));
  assert.equal(statusDoc.state, 'COMPLETED');
  assert.equal(statusDoc.percentComplete, 100);
  assert.equal(statusDoc.completedApps, 4);

  const sentinelDoc = JSON.parse(fs.readFileSync(res.paths.completionSentinelPath, 'utf8'));
  assert.equal(sentinelDoc.status, 'COMPLETED');
  assert.equal(sentinelDoc.perRepoEvidenceBundles.length, 4);
});

test('npr-2 & npr-3 & npr-4: Per-Git-repo evidence bundles (incl. monorepo) survive --prune-workspaces, persist 100% structured scan data to SQLite/MCP, and deliver junior-friendly plain-English reports', async () => {
  const tmp = mkTmp('foss-npr-bundle-');
  const dataDir = path.join(tmp, 'ledger');

  // 1. Standalone Java repo with Track C (commons-text), Track D (snakeyaml), Track E (commons-httpclient)
  const standaloneRepo = path.join(tmp, 'hk-remittance-service');
  writeJavaService(standaloneRepo);

  // 2. Monorepo containing 2 services (`services/pricer` & `services/ledger`) sharing ONE git_repo_url!
  const monoRepo = path.join(tmp, 'fx-monorepo');
  writeJavaService(path.join(monoRepo, 'services', 'pricer'));
  writeJavaService(path.join(monoRepo, 'services', 'ledger'));

  const standaloneUrl = 'https://git.hkbank.internal/payments/hk-remittance-service.git';
  const monoUrl = 'https://git.hkbank.internal/treasury/fx-monorepo.git';

  const sampleComponents = [
    {
      packageUrl: 'pkg:maven/org.apache.commons/commons-text@1.9',
      componentIdentifier: { format: 'maven', coordinates: { groupId: 'org.apache.commons', artifactId: 'commons-text', version: '1.9' } },
      securityData: { securityIssues: [{ reference: 'CVE-2022-42889', severity: 9.8, cwe: 'CWE-94' }] },
      remediation: { versionChanges: [{ type: 'next-no-violations', data: { component: { componentIdentifier: { coordinates: { version: '1.12.0' } } } } }] }
    },
    {
      packageUrl: 'pkg:maven/org.yaml/snakeyaml@1.33',
      componentIdentifier: { format: 'maven', coordinates: { groupId: 'org.yaml', artifactId: 'snakeyaml', version: '1.33' } },
      securityData: { securityIssues: [{ reference: 'CVE-2022-1471', severity: 9.8, cwe: 'CWE-502' }] },
      remediation: { versionChanges: [{ type: 'next-no-violations', data: { component: { componentIdentifier: { coordinates: { version: '2.2' } } } } }] }
    },
    {
      packageUrl: 'pkg:maven/commons-httpclient/commons-httpclient@3.1',
      componentIdentifier: { format: 'maven', coordinates: { groupId: 'commons-httpclient', artifactId: 'commons-httpclient', version: '3.1' } },
      securityData: { securityIssues: [{ reference: 'CVE-2012-6153', severity: 7.5, cwe: 'CWE-297' }] }
    }
  ];

  const res = await runDailyCyberOrgScan({
    apps: [
      { git_repo_url: standaloneUrl, application_id: 'hk-remit-svc', org_unit: 'Payments' },
      { git_repo_url: monoUrl, application_id: 'hk-fx-pricer', subpath: 'services/pricer', org_unit: 'Treasury' },
      { git_repo_url: monoUrl, application_id: 'hk-fx-ledger', subpath: 'services/ledger', org_unit: 'Treasury' }
    ],
    repoMap: {
      [standaloneUrl]: standaloneRepo,
      [monoUrl]: monoRepo
    },
    iqEvalMap: {
      'hk-remit-svc': { reportId: 'r-remit', components: sampleComponents },
      'hk-fx-pricer': { reportId: 'r-pricer', components: [sampleComponents[0]] },
      'hk-fx-ledger': { reportId: 'r-ledger', components: [sampleComponents[1]] }
    },
    dataDir,
    workRoot: path.join(tmp, 'work'),
    snapshotDate: '2026-12-17',
    runId: 'repo-bundle-e2e',
    offline: true,
    pruneWorkspaces: true, // CRITICAL: temp workspaces are deleted immediately — per-Git-repo bundles MUST survive!
    baselineProbe: async ({ repoDir }) => {
      const logDir = path.join(repoDir, '.foss-remediator', 'logs');
      fs.mkdirSync(logDir, { recursive: true });
      const logPath = path.join(logDir, 'baseline-build.log');
      fs.writeFileSync(logPath, 'BASELINE BUILD OK\n', 'utf8');
      return { passed: true, exitCode: 0, logPath, output: 'baseline ok' };
    },
    postBuildProbe: async ({ repoDir }) => {
      const logDir = path.join(repoDir, '.foss-remediator', 'logs');
      fs.mkdirSync(logDir, { recursive: true });
      const logPath = path.join(logDir, 'post-build.log');
      fs.writeFileSync(logPath, 'POST BUILD OK\n', 'utf8');
      return { passed: true, exitCode: 0, logPath, output: 'post-build ok' };
    }
  });

  // 1. Verify temp workspaces were pruned cleanly, YET 2 per-Git-repo bundles exist (1 standalone + 1 merged monorepo)!
  assert.equal(res.perRepoEvidenceBundles.length, 2, '3 apps across 2 Git repos must produce exactly 2 per-Git-repo evidence bundles');
  for (const app of res.apps) {
    assert.equal(fs.existsSync(app.repoDir), false, 'Temp workspace must be pruned');
    assert.ok(app.evidenceBundleDir && fs.existsSync(app.evidenceBundleDir), 'Per-Git-repo evidence bundle must survive workspace pruning!');
    assert.ok(app.reviewReportPath && fs.existsSync(app.reviewReportPath), 'Remapped HUMAN_REVIEW_REPORT.md must exist inside persistent bundle!');
  }

  const standaloneBundle = res.perRepoEvidenceBundles.find((b) => b.gitRepoUrl === standaloneUrl);
  const monoBundle = res.perRepoEvidenceBundles.find((b) => b.gitRepoUrl === monoUrl);
  assert.ok(standaloneBundle && monoBundle);
  assert.deepEqual(monoBundle.applicationIds.sort(), ['hk-fx-ledger', 'hk-fx-pricer'], 'Monorepo bundle must merge both apps cleanly under ONE Git repo folder');

  // Verify tamper-evident manifest.sha256 checksums match actual files on disk!
  const manifestLines = fs.readFileSync(standaloneBundle.manifestSha256Path, 'utf8').trim().split(/\r?\n/);
  assert.ok(manifestLines.length >= 10, `Expected full evidence files in manifest.sha256 (got ${manifestLines.length})`);
  for (const line of manifestLines) {
    const [expectedHash, relFile] = line.split(/\s{2,}/);
    const fullPath = path.join(standaloneBundle.bundleDir, relFile);
    assert.ok(fs.existsSync(fullPath), `File listed in manifest.sha256 must exist: ${relFile}`);
    const actualHash = crypto.createHash('sha256').update(fs.readFileSync(fullPath)).digest('hex');
    assert.equal(actualHash, expectedHash, `SHA-256 mismatch on ${relFile}`);
  }
  assert.ok(fs.existsSync(path.join(standaloneBundle.bundleDir, 'build-logs', 'post-build.log')), 'Build verification log must be preserved inside bundle!');
  assert.ok(fs.existsSync(path.join(standaloneBundle.latestBundleDir, 'repo-evidence-package.json')), 'Latest per-repo bundle mirror must be promoted');

  // 2. Verify 100% structured scanned report data is persisted in SQLite WAL AND queryable via read-only MCP `foss_query`!
  const roLedger = openCyberLedger(dataDir, { readonly: true });
  try {
    const latest = roLedger.queryLatestByApp();
    const remitApp = latest.applications.find((a) => a.applicationId === 'hk-remit-svc');
    assert.equal(remitApp.evidenceBundleDir, standaloneBundle.bundleDir);
    assert.equal(remitApp.buildEvidence?.verified, true);
    assert.ok(remitApp.postRemediationScan?.executed === true);
    assert.equal(remitApp.structuredReport?.quickWinCount, 1);
    assert.equal(remitApp.structuredReport?.scrutinyCount, 2);

    const snakeFinding = remitApp.findings.find((f) => f.cveId === 'CVE-2022-1471');
    assert.ok(snakeFinding.blastRiskTier, 'Finding must persist blastRiskTier in SQLite');
    assert.ok(typeof snakeFinding.blastScore === 'number', 'Finding must persist blastScore in SQLite');
    assert.ok(snakeFinding.plainEnglishSummary, 'Finding must persist plainEnglishSummary in SQLite');
    assert.ok(snakeFinding.deepDivePath && fs.existsSync(snakeFinding.deepDivePath), 'Persisted deepDivePath must point to real surviving bundle file');
    assert.ok(snakeFinding.detail?.juniorGuide?.yourNextSteps?.length >= 2, 'Finding detail_json must persist full juniorGuide');
    assert.ok(snakeFinding.detail?.architecturalImpact?.callPaths?.length >= 1, 'Finding detail_json must persist full callPaths');

    const bundlesQuery = roLedger.queryRepoBundles();
    assert.equal(bundlesQuery.totalRepos, 2);
  } finally {
    roLedger.close();
  }

  // Verify read-only MCP `foss_query` (`action: 'repo-bundles'`) works out-of-the-box!
  const mcpPath = path.join(ROOT, 'harness', 'mcp-server.mjs');
  const reqs = [
    JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05' } }),
    JSON.stringify({
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/call',
      params: { name: 'foss_query', arguments: { action: 'repo-bundles', dataDir } }
    })
  ].join('\n') + '\n';
  const mcpRes = spawnSync(process.execPath, [mcpPath], {
    input: reqs,
    encoding: 'utf8',
    env: { ...process.env, FOSS_MCP_ROLE: 'reader' },
    timeout: 15000
  });
  assert.equal(mcpRes.status, 0, mcpRes.stderr);
  const mcpLines = mcpRes.stdout.trim().split(/\r?\n/).map((l) => JSON.parse(l));
  const mcpBundles = JSON.parse(mcpLines[1].result.content[0].text);
  assert.equal(mcpBundles.totalRepos, 2);

  // 3. Verify Junior-Friendly Plain-English Writing, Strict GFM Markdown, and ZERO "Principal Engineer" wording!
  const filesToCheck = [
    standaloneBundle.humanReviewReportPath,
    standaloneBundle.repoReviewReportPath,
    monoBundle.repoReviewReportPath,
    path.join(standaloneBundle.bundleDir, 'evidence', 'CVE-2022-42889', 'DEEP_DIVE.md'),
    path.join(standaloneBundle.bundleDir, 'evidence', 'CVE-2022-1471', 'DEEP_DIVE.md'),
    path.join(standaloneBundle.bundleDir, 'evidence', 'CVE-2022-1471', 'COVERAGE_IMPACT_AND_TEST_PROPOSAL.md'),
    path.join(standaloneBundle.bundleDir, 'evidence', 'CVE-2012-6153', 'DEEP_DIVE.md'),
    path.join(standaloneBundle.bundleDir, 'evidence', 'CVE-2012-6153', 'REMEDIATION_PLAN_PROPOSAL.md')
  ];
  for (const f of filesToCheck) {
    assert.ok(fs.existsSync(f), `Expected report file to exist: ${f}`);
    const content = fs.readFileSync(f, 'utf8');
    const gfm = validateMarkdownFormat(content);
    assert.equal(gfm.valid, true, `GFM Markdown lint failed on ${path.basename(f)}: ${JSON.stringify(gfm.errors)}`);
    assert.doesNotMatch(content, /Principal Engineer/i, `Must NEVER contain "Principal Engineer" wording in ${path.basename(f)}`);
  }

  const humanMd = fs.readFileSync(standaloneBundle.humanReviewReportPath, 'utf8');
  assert.match(humanMd, /## 0\. Start Here — Action Plan for Developers \(Plain English\)/);
  assert.match(humanMd, /Quick Glossary for Developers \(Plain English\)/);

  const deepDiveD = fs.readFileSync(path.join(standaloneBundle.bundleDir, 'evidence', 'CVE-2022-1471', 'DEEP_DIVE.md'), 'utf8');
  assert.match(deepDiveD, /## Plain-English Walkthrough \(Start Here — Junior-Friendly Guide\)/);
  assert.match(deepDiveD, /1\. What is wrong\?/);
  assert.match(deepDiveD, /2\. Does this actually affect our code\?/);
  assert.match(deepDiveD, /5\. Your Exact Next Steps:/);
  assert.match(deepDiveD, /In Plain English:/);

  const trackEProp = fs.readFileSync(path.join(standaloneBundle.bundleDir, 'evidence', 'CVE-2012-6153', 'REMEDIATION_PLAN_PROPOSAL.md'), 'utf8');
  assert.match(trackEProp, /## Plain-English Summary \(What This Means for Your Team\)/);
});

test('npr-5: Sonatype IQ report URLs (baseline, derived, post-scan & CSV) persist in SQLite and app-breakdown queries work via SQL views, CLI, and MCP', async () => {
  const root = mkTmp('foss-iq-url-breakdown-');
  const dataDir = path.join(root, 'ledger-data');
  const dbPath = path.join(dataDir, 'foss-ledger.sqlite');
  const javaDir = path.join(root, 'remit-java');
  const reactDir = path.join(root, 'portal-react');
  writeJavaService(javaDir);
  writeReactApp(reactDir);

  const iqServer = 'https://iq.hkbank.internal:8070/nexus-iq';
  const explicitJavaIqUrl = `${iqServer}/ui/links/application/hk-remit-java/report/rep-java-1001`;
  const postScanJavaIqUrl = `${iqServer}/ui/links/application/hk-remit-java/report/rep-java-1002-post`;
  const expectedDerivedReactIqUrl = `${iqServer}/ui/links/application/hk-portal-react/report/rep-react-2001`;

  const catalogCsv = path.join(root, 'org-catalog.csv');
  fs.writeFileSync(
    catalogCsv,
    [
      'git_repo_url,application_id,app_name,branch,subpath,org_unit,owner_team',
      'https://github.hkbank.internal/payments/remit-java.git,hk-remit-java,HK Remit Java,main,,Payments,FPS-Squad',
      'https://github.hkbank.internal/channels/portal-react.git,hk-portal-react,HK Portal React,main,,Channels,Web-Squad'
    ].join('\n') + '\n',
    'utf8'
  );

  await runDailyCyberOrgScan({
    catalogPath: catalogCsv,
    dataDir,
    dbPath,
    workRoot: path.join(root, 'work'),
    snapshotDate: '2026-12-17',
    iqBaseUrl: iqServer,
    repoMap: {
      'https://github.hkbank.internal/payments/remit-java.git': javaDir,
      'https://github.hkbank.internal/channels/portal-react.git': reactDir
    },
    iqEvalMap: {
      'hk-remit-java': {
        reportId: 'rep-java-1001',
        reportHtmlUrl: explicitJavaIqUrl,
        components: [
          {
            packageUrl: 'pkg:maven/org.apache.commons/commons-text@1.9',
            componentIdentifier: { format: 'maven', coordinates: { groupId: 'org.apache.commons', artifactId: 'commons-text', version: '1.9' } },
            remediation: { versionChanges: [{ type: 'next-no-violations', data: { component: { componentIdentifier: { coordinates: { version: '1.12.0' } } } } }] },
            securityData: { securityIssues: [{ reference: 'CVE-2022-42889', severity: 9.8, cwe: 'CWE-94' }] }
          },
          {
            packageUrl: 'pkg:maven/org.yaml/snakeyaml@1.33',
            componentIdentifier: { format: 'maven', coordinates: { groupId: 'org.yaml', artifactId: 'snakeyaml', version: '1.33' } },
            remediation: { versionChanges: [{ type: 'next-no-violations', data: { component: { componentIdentifier: { coordinates: { version: '2.3' } } } } }] },
            securityData: { securityIssues: [{ reference: 'CVE-2022-1471', severity: 9.8, cwe: 'CWE-502' }] }
          },
          {
            packageUrl: 'pkg:maven/commons-httpclient/commons-httpclient@3.1',
            componentIdentifier: { format: 'maven', coordinates: { groupId: 'commons-httpclient', artifactId: 'commons-httpclient', version: '3.1' } },
            securityData: { securityIssues: [{ reference: 'CVE-2012-6153', severity: 7.5, cwe: 'CWE-295' }] }
          }
        ]
      },
      // Intentionally omit reportHtmlUrl to verify fallback resolution from iqServerUrl + applicationId + reportId!
      'hk-portal-react': {
        reportId: 'rep-react-2001',
        components: [
          {
            packageUrl: 'pkg:npm/axios@1.6.0',
            componentIdentifier: { format: 'npm', coordinates: { name: 'axios', version: '1.6.0' } },
            remediation: { versionChanges: [{ type: 'next-no-violations', data: { component: { componentIdentifier: { coordinates: { version: '1.7.7' } } } } }] },
            securityData: { securityIssues: [{ reference: 'CVE-2024-39338', severity: 7.5 }] }
          }
        ]
      }
    },
    nexusVersionMap: {
      'org.apache.commons:commons-text': ['1.9', '1.12.0'],
      'org.yaml:snakeyaml': ['1.33', '2.3'],
      'commons-httpclient:commons-httpclient': ['3.1'],
      axios: ['1.6.0', '1.7.7']
    },
    postRemediationScanFn: async ({ applicationId }) => ({
      source: 'SONATYPE_IQ_POST_REMEDIATION_SCAN',
      reportUrl: applicationId === 'hk-remit-java' ? postScanJavaIqUrl : null,
      verifiedClearedCveIds: applicationId === 'hk-remit-java' ? ['CVE-2022-42889'] : ['CVE-2024-39338'],
      remainingCveIds: applicationId === 'hk-remit-java' ? ['CVE-2022-1471', 'CVE-2012-6153'] : []
    }),
    baselineProbe: async () => ({ passed: true, exitCode: 0, output: 'ok' }),
    postBuildProbe: async () => ({ passed: true, exitCode: 0, output: 'ok' }),
    pruneWorkspaces: true,
    showProgress: false,
    offline: true
  });

  // 1. Verify raw SQLite tables & built-in SQL views directly!
  const roLedger = openCyberLedger(dataDir, { readonly: true, dbPath });
  try {
    const appRow = roLedger.db
      .prepare(`SELECT application_id, iq_server_url, latest_iq_report_url FROM applications WHERE application_id = ?`)
      .get('hk-remit-java');
    assert.equal(appRow.iq_server_url, iqServer);
    assert.equal(appRow.latest_iq_report_url, explicitJavaIqUrl);

    const snapRow = roLedger.db
      .prepare(`SELECT iq_report_id, iq_report_url, post_iq_report_url FROM app_snapshots WHERE application_id = ?`)
      .get('hk-remit-java');
    assert.equal(snapRow.iq_report_id, 'rep-java-1001');
    assert.equal(snapRow.iq_report_url, explicitJavaIqUrl);
    assert.equal(snapRow.post_iq_report_url, postScanJavaIqUrl);

    const reactSnapRow = roLedger.db
      .prepare(`SELECT iq_report_url FROM app_snapshots WHERE application_id = ?`)
      .get('hk-portal-react');
    assert.equal(
      reactSnapRow.iq_report_url,
      expectedDerivedReactIqUrl,
      'Must derive & persist canonical Sonatype IQ UI URL when fixture omits reportHtmlUrl'
    );

    const findingUrlRows = roLedger.db
      .prepare(`SELECT finding_id, iq_report_url FROM findings WHERE application_id = ?`)
      .all('hk-remit-java');
    assert.equal(findingUrlRows.length, 3);
    assert.ok(findingUrlRows.every((r) => r.iq_report_url === explicitJavaIqUrl), 'Every finding row must persist iq_report_url');

    // Verify built-in 1-line SQL views (`v_latest_app_vulnerability_breakdown` & `v_latest_app_findings`)!
    const viewRows = roLedger.db
      .prepare(`SELECT * FROM v_latest_app_vulnerability_breakdown ORDER BY application_id`)
      .all();
    assert.equal(viewRows.length, 2);
    const javaView = viewRows.find((r) => r.application_id === 'hk-remit-java');
    assert.equal(javaView.iq_report_url, explicitJavaIqUrl);
    assert.equal(javaView.post_iq_report_url, postScanJavaIqUrl);
    assert.equal(javaView.total_findings, 3);
    assert.equal(javaView.cleared_findings, 1);
    assert.equal(javaView.open_findings, 2);
    assert.equal(javaView.track_minor_upgrade, 1);
    assert.equal(javaView.track_major_upgrade, 1);
    assert.equal(javaView.track_no_fix, 1);

    const viewFindings = roLedger.db
      .prepare(`SELECT finding_id, iq_report_url, post_iq_report_url FROM v_latest_app_findings WHERE application_id = ?`)
      .all('hk-remit-java');
    assert.equal(viewFindings.length, 3);
    assert.ok(viewFindings.every((r) => r.iq_report_url === explicitJavaIqUrl && r.post_iq_report_url === postScanJavaIqUrl));

    // 2. Verify rich ledger API `queryAppVulnerabilityBreakdown()`!
    const allBreakdown = roLedger.queryAppVulnerabilityBreakdown();
    assert.equal(allBreakdown.totalApps, 2);
    assert.equal(allBreakdown.portfolioTotals.totalFindings, 4);
    assert.equal(allBreakdown.portfolioTotals.clearedFindings, 2);
    assert.equal(allBreakdown.portfolioTotals.openFindings, 2);
    assert.equal(allBreakdown.applications[0].applicationId, 'hk-remit-java', 'Highest-open-risk app should sort first');

    const javaBd = allBreakdown.applications[0];
    assert.equal(javaBd.iqReportUrl, explicitJavaIqUrl);
    assert.equal(javaBd.postIqReportUrl, postScanJavaIqUrl);
    assert.deepEqual(javaBd.iqReportUrls.sort(), [explicitJavaIqUrl, postScanJavaIqUrl].sort());
    assert.equal(javaBd.byTrack.MINOR_OR_PATCH_UPGRADE.cleared, 1);
    assert.equal(javaBd.byTrack.MAJOR_UPGRADE_DEEP_DIVE.open, 1);
    assert.equal(javaBd.byTrack.NO_FIX_REMEDIATION_PLAN.open, 1);
    assert.equal(javaBd.byPackage.length, 3);

    const onlyOpenJava = roLedger.queryAppVulnerabilityBreakdown({ applicationId: 'hk-remit-java', onlyOpen: true });
    assert.equal(onlyOpenJava.totalApps, 1);
    assert.equal(onlyOpenJava.applications[0].totals.totalFindings, 2);
    assert.equal(onlyOpenJava.applications[0].findings.every((f) => !f.cleared), true);

    const searchRes = roLedger.searchFindingAcrossOrg({ findingId: 'CVE-2022-1471', onlyOpen: true });
    assert.equal(searchRes.matches[0].iqReportUrl, explicitJavaIqUrl);
  } finally {
    roLedger.close();
  }

  // 3. Verify CLI `query app-breakdown` (JSON + Markdown) and read-only MCP `foss_query` (`action: 'app-breakdown'`)!
  const cliPath = path.join(ROOT, 'harness', 'cli.mjs');
  const cliJsonRes = spawnSync(
    process.execPath,
    [cliPath, 'query', 'app-breakdown', '--db-path', dbPath, '--app-id', 'hk-remit-java'],
    { encoding: 'utf8', timeout: 15000 }
  );
  assert.equal(cliJsonRes.status, 0, cliJsonRes.stderr);
  const cliJson = JSON.parse(cliJsonRes.stdout);
  assert.equal(cliJson.totalApps, 1);
  assert.equal(cliJson.applications[0].iqReportUrl, explicitJavaIqUrl);
  assert.equal(cliJson.applications[0].postIqReportUrl, postScanJavaIqUrl);

  const cliMdRes = spawnSync(
    process.execPath,
    [cliPath, 'query', 'app-breakdown', '--db-path', dbPath, '--format', 'markdown'],
    { encoding: 'utf8', timeout: 15000 }
  );
  assert.equal(cliMdRes.status, 0, cliMdRes.stderr);
  assert.equal(validateMarkdownFormat(cliMdRes.stdout).valid, true);
  assert.match(cliMdRes.stdout, /rep-java-1001/);
  assert.match(cliMdRes.stdout, /rep-java-1002-post/);
  assert.match(cliMdRes.stdout, /rep-react-2001/);

  const mcpPath = path.join(ROOT, 'harness', 'mcp-server.mjs');
  const mcpPayload =
    [
      JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05' } }),
      JSON.stringify({
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/call',
        params: {
          name: 'foss_query',
          arguments: { action: 'app-breakdown', dbPath, applicationId: 'hk-remit-java', format: 'markdown' }
        }
      })
    ].join('\n') + '\n';
  const mcpRes = spawnSync(process.execPath, [mcpPath], {
    input: mcpPayload,
    encoding: 'utf8',
    env: { ...process.env, FOSS_MCP_ROLE: 'reader' },
    timeout: 15000
  });
  assert.equal(mcpRes.status, 0, mcpRes.stderr);
  const mcpLines = mcpRes.stdout.trim().split(/\r?\n/).map((l) => JSON.parse(l));
  const mcpOut = JSON.parse(mcpLines[1].result.content[0].text);
  assert.equal(mcpOut.applications[0].iqReportUrl, explicitJavaIqUrl);
  assert.equal(validateMarkdownFormat(mcpOut.markdown).valid, true);

  // 4. Also verify CSV `portfolio-run --db-path` persists CSV-supplied `sonatype_iq_report` URL into SQLite!
  const csvPath = path.join(root, 'ci-sast.csv');
  const csvIqUrl = `${iqServer}/ui/links/application/hk-portal-csv/report/rep-csv-5555`;
  fs.writeFileSync(
    csvPath,
    [
      'github_url,cve_id,package,installed_version,severity,sonatype_iq_report',
      `https://github.hkbank.internal/channels/portal-csv.git,CVE-2024-39338,axios,1.6.0,HIGH,${csvIqUrl}`
    ].join('\n') + '\n',
    'utf8'
  );
  const csvDbPath = path.join(root, 'csv-ledger', 'foss-ledger.sqlite');
  await runParallelPortfolio({
    csvPath,
    outDir: path.join(root, 'portfolio-out'),
    dbPath: csvDbPath,
    iqBaseUrl: iqServer,
    repoMap: { 'https://github.hkbank.internal/channels/portal-csv.git': reactDir },
    nexusVersionMap: { axios: ['1.6.0', '1.7.7'] },
    baselineProbe: async () => ({ passed: true, exitCode: 0, output: 'ok' }),
    postBuildProbe: async () => ({ passed: true, exitCode: 0, output: 'ok' }),
    offline: true,
    showProgress: false
  });
  const csvLedger = openCyberLedger(null, { readonly: true, dbPath: csvDbPath });
  try {
    const csvBd = csvLedger.queryAppVulnerabilityBreakdown();
    assert.equal(csvBd.totalApps, 1);
    assert.equal(csvBd.applications[0].iqReportUrl, csvIqUrl);
    assert.equal(csvBd.applications[0].findings[0].iqReportUrl, csvIqUrl);
  } finally {
    csvLedger.close();
  }
});
