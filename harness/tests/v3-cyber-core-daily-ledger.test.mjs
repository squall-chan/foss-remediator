import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { parseOrgRepoCatalog } from '../lib/csv-intake.mjs';
import { extractAgentDirectives, resolveSonatypeIqServerUrl } from '../lib/sdlc-context.mjs';
import { buildLanguageIqScanPlan, createIqDiscoveryCoordinator, queryIqComponentRemediation } from '../lib/sonatype-iq-scanner.mjs';
import { openCyberLedger, resolveLedgerPaths } from '../lib/ledger-store.mjs';
import { discoverMarkdownSkills, listCyberTasks, runDailyCyberOrgScan } from '../lib/cyber-core.mjs';
import { validateMarkdownFormat } from '../lib/markdown-lint.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '../..');

function mkTmp(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('v3-1: Minimal org repo catalog requires ONLY (git_repo_url, application_id) and supports monorepos via subpath', () => {
  const csv = [
    'git_repo_url,application_id,branch,subpath,org_unit,owner_team',
    'https://git.bank.internal/payments/remittance.git,hk-remit-svc,main,,Payments,FPS',
    'https://git.bank.internal/treasury/fx-mono.git,hk-fx-pricer,main,services/pricer,Treasury,FX',
    'https://git.bank.internal/treasury/fx-mono.git,hk-fx-ledger,main,services/ledger,Treasury,FX',
    'https://git.bank.internal/treasury/fx-mono.git,hk-fx-pricer,main,services/pricer,Treasury,FX'
  ].join('\n');

  const { apps, warnings } = parseOrgRepoCatalog(csv);
  assert.equal(apps.length, 3, 'Monorepo with 2 distinct application_ids must produce 2 distinct entries and dedup duplicates');
  assert.equal(warnings.length, 1);
  assert.equal(apps[1].subpath, 'services/pricer');
  assert.equal(apps[2].subpath, 'services/ledger');
  assert.equal(apps[0].orgUnit, 'Payments');
});

test('v3-2: Agent.md parser extracts Sonatype IQ server URL, stage, cyber tool URLs, and flags plaintext secret leaks (GR-004)', () => {
  const tmp = mkTmp('foss-v3-agentmd-');
  const agentMd = [
    '# Bank Application Engineering Context',
    '- **Sonatype IQ Server:** https://iq.hkbank.internal:8070/nexus-iq/',
    '- **Sonatype IQ Stage:** build',
    '- **SonarQube URL:** https://sonar.hkbank.internal',
    '- **Confluence SDLC:** https://confluence.hkbank.internal/pages/viewpage.action?pageId=9911',
    '- sonatype_iq_password=SuperSecretPlaintext123!'
  ].join('\n');
  fs.writeFileSync(path.join(tmp, 'Agent.md'), agentMd, 'utf8');

  const dirs = extractAgentDirectives(agentMd);
  assert.equal(dirs.sonatypeIqServerUrl, 'https://iq.hkbank.internal:8070/nexus-iq');
  assert.equal(dirs.sonatypeIqStage, 'build');
  assert.equal(dirs.cyberToolUrls.sonarqube, 'https://sonar.hkbank.internal');
  assert.ok(dirs.secretHygieneWarnings.length >= 1, 'Must flag GR-004 credential hygiene warning when plaintext password appears in Agent.md');

  const resolved = resolveSonatypeIqServerUrl({ repoDir: tmp, env: {} });
  assert.equal(resolved.url, 'https://iq.hkbank.internal:8070/nexus-iq');
  assert.equal(resolved.source, 'repo:Agent.md');
});

test('v3-3: Polyglot build-time Sonatype IQ scan planner adapts across Java Maven, Node, Python, Go and enforces IQ semaphore', async () => {
  const tmp = mkTmp('foss-v3-iqplan-');
  const javaDir = path.join(tmp, 'java-app');
  const nodeDir = path.join(tmp, 'node-app');
  const pyDir = path.join(tmp, 'py-app');
  fs.mkdirSync(javaDir, { recursive: true });
  fs.mkdirSync(nodeDir, { recursive: true });
  fs.mkdirSync(pyDir, { recursive: true });
  fs.writeFileSync(path.join(nodeDir, 'package-lock.json'), '{}', 'utf8');
  fs.writeFileSync(path.join(pyDir, 'requirements.txt'), 'requests==2.30.0\n', 'utf8');

  const jPlan = buildLanguageIqScanPlan({ repoDir: javaDir, ecosystem: 'java-maven', applicationId: 'app-java', iqServerUrl: 'https://iq.bank.local' });
  assert.equal(jPlan.primary.tool, 'clm-maven-plugin');
  assert.ok(jPlan.primary.args.includes('-Dclm.applicationId=app-java'));
  assert.equal(jPlan.fallback.tool, 'nexus-iq-cli');

  const nPlan = buildLanguageIqScanPlan({ repoDir: nodeDir, ecosystem: 'node-npm', applicationId: 'app-node', iqServerUrl: 'https://iq.bank.local' });
  assert.equal(nPlan.primary.tool, 'nexus-iq-cli');
  assert.ok(nPlan.scanTargets.includes('package-lock.json'));

  const pPlan = buildLanguageIqScanPlan({ repoDir: pyDir, ecosystem: 'python-pip', applicationId: 'app-py', iqServerUrl: 'https://iq.bank.local' });
  assert.ok(pPlan.scanTargets.includes('requirements.txt'));

  // Verify bounded IQ concurrency semaphore never exceeds maxIqConcurrency=2 across 5 parallel evaluations
  const coord = createIqDiscoveryCoordinator({ maxIqConcurrency: 2 });
  let inFlight = 0;
  let peak = 0;
  await Promise.all(
    ['a1', 'a2', 'a3', 'a4', 'a5'].map((id) =>
      coord.discoverForApplication({
        repoDir: nodeDir,
        repoUrl: `https://git.bank.local/${id}.git`,
        ecosystem: 'node-npm',
        applicationId: id,
        iqServerUrl: 'https://iq.bank.local',
        iqScanExecutor: async () => {
          inFlight++;
          peak = Math.max(peak, inFlight);
          await new Promise((r) => setTimeout(r, 35));
          inFlight--;
          return { reportId: `r-${id}`, components: [] };
        }
      })
    )
  );
  assert.ok(peak <= 2, `IQ semaphore must cap peak concurrent IQ scans <= 2 (got ${peak})`);
});

test('v3-4: End-to-End Day-1 -> Day-2 Org Daily Run into SQLite WAL ledger, immutable snapshots, daily diffs, and read-only MCP foss_query', async () => {
  const tmp = mkTmp('foss-v3-daily-e2e-');
  const dataDir = path.join(tmp, 'cyber-ledger');
  const workRoot = path.join(tmp, 'workspaces');

  // Copy real Java + React example repos and add Agent.md providing Sonatype IQ server URL
  const javaRepo = path.join(tmp, 'java-remit');
  const reactRepo = path.join(tmp, 'react-portal');
  fs.cpSync(path.join(ROOT, 'examples', 'java-springboot-remittance'), javaRepo, {
    recursive: true,
    filter: (s) => !s.includes('.foss-remediator') && !s.includes('target')
  });
  fs.cpSync(path.join(ROOT, 'examples', 'react-remittance-portal'), reactRepo, {
    recursive: true,
    filter: (s) => !s.includes('.foss-remediator') && !s.includes('node_modules')
  });
  fs.writeFileSync(path.join(javaRepo, 'Agent.md'), '# App Context\n- **Sonatype IQ Server:** https://iq.hkbank.internal/nexus-iq\n', 'utf8');
  fs.writeFileSync(path.join(reactRepo, 'Agent.md'), '# Portal Context\n- **Sonatype IQ Server:** https://iq.hkbank.internal/nexus-iq\n', 'utf8');

  // Minimal org catalog CSV — ZERO CVE IDs!
  const catalogPath = path.join(tmp, 'org-repos.csv');
  fs.writeFileSync(
    catalogPath,
    [
      'git_repo_url,application_id,branch,org_unit,owner_team',
      'https://github.hkbank.internal/payments/hk-remittance-service.git,hk-remit-java,main,Payments,FPS-Squad',
      'https://github.hkbank.internal/channels/hk-remittance-portal.git,hk-portal-react,main,Channels,Web-Squad'
    ].join('\n') + '\n',
    'utf8'
  );
  const repoMap = {
    'https://github.hkbank.internal/payments/hk-remittance-service.git': javaRepo,
    'https://github.hkbank.internal/channels/hk-remittance-portal.git': reactRepo
  };

  // Day 1 (2026-12-15): Sonatype IQ build discovery reports snakeyaml (Track D open) + commons-text (Track C cleared) in Java, and marked (Track D open) in React
  const day1IqMap = {
    'hk-remit-java': {
      reportId: 'rpt-d1-java',
      reportHtmlUrl: 'https://iq.hkbank.internal/nexus-iq/ui/links/application/hk-remit-java/report/rpt-d1-java',
      components: [
        {
          packageUrl: 'pkg:maven/org.yaml/snakeyaml@1.33',
          componentIdentifier: { format: 'maven', coordinates: { groupId: 'org.yaml', artifactId: 'snakeyaml', version: '1.33' } },
          securityData: { securityIssues: [{ reference: 'CVE-2022-1471', severity: 9.8 }] }
        },
        {
          packageUrl: 'pkg:maven/org.apache.commons/commons-text@1.9',
          componentIdentifier: { format: 'maven', coordinates: { groupId: 'org.apache.commons', artifactId: 'commons-text', version: '1.9' } },
          securityData: { securityIssues: [{ reference: 'CVE-2022-42889', severity: 9.8 }] }
        }
      ]
    },
    'hk-portal-react': {
      reportId: 'rpt-d1-react',
      reportHtmlUrl: 'https://iq.hkbank.internal/nexus-iq/ui/links/application/hk-portal-react/report/rpt-d1-react',
      components: [
        {
          packageUrl: 'pkg:npm/marked@3.0.8',
          componentIdentifier: { format: 'npm', coordinates: { packageId: 'marked', version: '3.0.8' } },
          securityData: { securityIssues: [{ reference: 'CVE-2022-21680', severity: 7.5 }] }
        }
      ]
    }
  };

  const day1 = await runDailyCyberOrgScan({
    catalogPath,
    repoMap,
    dataDir,
    workRoot,
    snapshotDate: '2026-12-15',
    runId: 'daily-2026-12-15-r1',
    iqEvalMap: day1IqMap,
    offline: true,
    pruneWorkspaces: true,
    baselineProbe: async () => ({ passed: true, exitCode: 0, output: 'baseline ok' }),
    postBuildProbe: async () => ({ passed: true, exitCode: 0, output: 'post-build ok' })
  });

  assert.equal(day1.summary.totalApps, 2);
  assert.equal(day1.summary.buildVerifiedApps, 2);
  assert.equal(day1.apps[0].iqServerUrl, 'https://iq.hkbank.internal/nexus-iq', 'Must resolve IQ server URL from repo Agent.md');
  assert.ok(fs.existsSync(day1.paths.dbPath), 'foss-ledger.sqlite must be created');
  assert.ok(fs.existsSync(day1.paths.findingsNdjsonPath), 'findings.ndjson must be created');
  assert.ok(fs.existsSync(day1.paths.manifestPath), 'manifest.sha256 must be created');
  assert.ok(fs.existsSync(day1.paths.latestSnapshotPath), 'latest/snapshot.json must be atomically promoted');
  // Verify workspace GC pruned temp folders
  assert.equal(fs.existsSync(day1.apps[0].repoDir), false, 'pruneWorkspaces must clean up temp workspace immediately after run');

  // Day 2 (2026-12-16): same commit SHA -> snakeyaml RESOLVED, NEW zero-day CVE-2026-99999 disclosed in React, and React build regressed!
  const day2IqMap = {
    'hk-remit-java': {
      reportId: 'rpt-d2-java',
      components: [] // All resolved on Day 2!
    },
    'hk-portal-react': {
      reportId: 'rpt-d2-react',
      components: [
        {
          packageUrl: 'pkg:npm/marked@3.0.8',
          componentIdentifier: { format: 'npm', coordinates: { packageId: 'marked', version: '3.0.8' } },
          securityData: { securityIssues: [{ reference: 'CVE-2022-21680', severity: 9.1 }] } // Escalated HIGH -> CRITICAL!
        },
        {
          packageUrl: 'pkg:npm/url-regex@5.0.0',
          componentIdentifier: { format: 'npm', coordinates: { packageId: 'url-regex', version: '5.0.0' } },
          securityData: { securityIssues: [{ reference: 'CVE-2020-7661', severity: 7.5 }] } // Newly disclosed on same commit!
        }
      ]
    }
  };

  const day2 = await runDailyCyberOrgScan({
    catalogPath,
    repoMap,
    dataDir,
    workRoot,
    snapshotDate: '2026-12-16',
    runId: 'daily-2026-12-16-r1',
    iqEvalMap: day2IqMap,
    offline: true,
    baselineProbe: async () => ({ passed: true, exitCode: 0, output: 'ok' }),
    postBuildProbe: async ({ appName }) =>
      appName === 'hk-portal-react'
        ? { passed: false, exitCode: 1, error: 'vite build failed' }
        : { passed: true, exitCode: 0, output: 'ok' }
  });

  assert.equal(day2.prevSnapshotDate, '2026-12-15');
  assert.equal(day2.diffSummary.resolvedCount, 1, 'snakeyaml resolved on Day 2');
  assert.equal(day2.diffSummary.newDisclosureCount, 1, 'Same commit SHA + new CVE must classify as NEW_DISCLOSURE');
  assert.equal(day2.diffSummary.escalatedCount, 1, 'marked HIGH->CRITICAL must classify as SEVERITY_OR_KEV_ESCALATED');
  assert.equal(day2.diffSummary.buildRegressionCount, 1, 'React build passing Day 1 -> failing Day 2 must classify as BUILD_REGRESSED');

  // Verify DAILY_DIFF_SUMMARY.md is valid GFM Markdown
  const diffMd = fs.readFileSync(day2.paths.dailyDiffMdPath, 'utf8');
  assert.equal(validateMarkdownFormat(diffMd).valid, true);

  // Verify idempotent same-day re-run does NOT create duplicate trend points
  await runDailyCyberOrgScan({
    catalogPath,
    repoMap,
    dataDir,
    workRoot,
    snapshotDate: '2026-12-16',
    runId: 'daily-2026-12-16-retry',
    iqEvalMap: day2IqMap,
    offline: true,
    baselineProbe: async () => ({ passed: true, exitCode: 0, output: 'ok' }),
    postBuildProbe: async () => ({ passed: true, exitCode: 0, output: 'ok' })
  });

  // External App / Agent Read-Only Query Verification (SQLite WAL + MCP FOSS_MCP_ROLE=reader)
  const roLedger = openCyberLedger(dataDir, { readonly: true });
  try {
    const trend = roLedger.queryTrend({ days: 7 });
    assert.equal(trend.points.length, 2, 'Same-day retry must UPSERT idempotently (exactly 2 daily trend points)');
    const blast = roLedger.searchFindingAcrossOrg({ findingId: 'CVE-2022-21680' });
    assert.equal(blast.affectedAppCount, 1);
    assert.equal(blast.matches[0].applicationId, 'hk-portal-react');
    assert.equal(blast.matches[0].firstSeenDate, '2026-12-15', 'Must carry forward first_seen_date from Day 1');
    assert.equal(blast.matches[0].ageDays, 1, 'Must compute age_days=1 on Day 2');
  } finally {
    roLedger.close();
  }

  // Test read-only MCP Server (`FOSS_MCP_ROLE=reader`) exposes ONLY `foss_query` and serves structured data
  const mcpPath = path.join(ROOT, 'harness', 'mcp-server.mjs');
  const reqs = [
    JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05' } }),
    JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' }),
    JSON.stringify({
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/call',
      params: { name: 'foss_query', arguments: { action: 'latest-by-app', dataDir } }
    })
  ].join('\n') + '\n';
  const mcpOut = spawnSync(process.execPath, [mcpPath], {
    input: reqs,
    encoding: 'utf8',
    env: { ...process.env, FOSS_MCP_ROLE: 'reader' },
    timeout: 15000
  });
  assert.equal(mcpOut.status, 0, mcpOut.stderr);
  const lines = mcpOut.stdout.trim().split(/\r?\n/).map((l) => JSON.parse(l));
  assert.equal(lines[1].result.tools.length, 1, 'FOSS_MCP_ROLE=reader must expose ONLY read-only foss_query');
  assert.equal(lines[1].result.tools[0].name, 'foss_query');
  const queried = JSON.parse(lines[2].result.content[0].text);
  assert.equal(queried.snapshotDate, '2026-12-16');
  assert.equal(queried.totalApps, 2);
});

test('v3-5: Versatile Cyber Core equips pure-Markdown external skills (0 JS code) and runs second cyber task (secret-hygiene) on shared ledger', async () => {
  // 1. Discover pure-Markdown skills and confirm BOTH contain zero JS/TS code
  const skills = discoverMarkdownSkills([
    path.join(ROOT, 'packages', 'foss-remediator-skill'),
    path.join(ROOT, 'packages', 'skills')
  ]);
  assert.ok(skills.some((s) => s.name === 'foss-remediator' && s.pureMarkdown === true));
  assert.ok(skills.some((s) => s.name === 'secret-hygiene' && s.pureMarkdown === true));
  assert.ok(listCyberTasks().some((t) => t.id === 'secret-hygiene'));

  // 2. Run `secret-hygiene` cyber task on the EXACT same Cyber Core Harness + SQLite WAL Ledger
  const tmp = mkTmp('foss-v3-secret-task-');
  const repoDir = path.join(tmp, 'payments-api');
  const dataDir = path.join(tmp, 'shared-cyber-ledger');
  fs.mkdirSync(repoDir, { recursive: true });
  fs.writeFileSync(path.join(repoDir, 'config.properties'), 'aws.key=AKIAIOSFODNN7HKBANK9\n', 'utf8');

  const res = await runDailyCyberOrgScan({
    apps: [{ git_repo_url: repoDir, application_id: 'payments-api', org_unit: 'Payments' }],
    taskId: 'secret-hygiene',
    skillDirs: [path.join(ROOT, 'packages', 'skills')],
    dataDir,
    snapshotDate: '2026-12-16',
    offline: true
  });

  assert.equal(res.taskId, 'secret-hygiene');
  assert.equal(res.summary.openFindings, 1);

  // Verify external CLI `query` reads secret-hygiene results cleanly from the shared SQLite ledger
  const cliOut = JSON.parse(
    execFileSync(
      process.execPath,
      [path.join(ROOT, 'harness', 'cli.mjs'), 'query', 'latest-by-app', '--store', dataDir, '--task', 'secret-hygiene'],
      { encoding: 'utf8' }
    )
  );
  assert.equal(cliOut.applications[0].findings[0].findingId, 'SEC-AWS-KEY');
});

test('v3-6: Configurable SQLite DB file path supports externally mounted sandbox folders via --db-path, env vars, CLI, and MCP foss_query', async () => {
  const tmp = mkTmp('foss-v3-mounted-db-');
  const snapshotDir = path.join(tmp, 'snapshots-root');
  const mountedVol = path.join(tmp, 'external-mounted-volume');
  const mountedDbFile = path.join(mountedVol, 'org-cyber.sqlite');

  // 1. Unit-check path precedence (explicit file, directory auto-append, env vars)
  const p1 = resolveLedgerPaths({ dataDir: snapshotDir, dbPath: mountedDbFile, env: {} });
  assert.equal(p1.dbPath, path.resolve(mountedDbFile));
  assert.equal(p1.dataDir, path.resolve(snapshotDir));

  const p2 = resolveLedgerPaths({ dbPath: mountedVol, env: {} });
  assert.equal(p2.dbPath, path.join(path.resolve(mountedVol), 'foss-ledger.sqlite'));
  assert.equal(p2.dataDir, path.resolve(mountedVol));

  const p3 = resolveLedgerPaths({ env: { FOSS_LEDGER_DB_PATH: mountedDbFile } });
  assert.equal(p3.dbPath, path.resolve(mountedDbFile));
  assert.equal(p3.dataDir, path.resolve(mountedVol));

  const p4 = resolveLedgerPaths({ env: { CYBER_LEDGER_DB_PATH: mountedDbFile, CYBER_DATA_DIR: snapshotDir } });
  assert.equal(p4.dbPath, path.resolve(mountedDbFile));
  assert.equal(p4.dataDir, path.resolve(snapshotDir));

  // 2. End-to-end daily run writing SQLite DB to mountedVol/org-cyber.sqlite while snapshots go to snapshotDir
  const repoDir = path.join(tmp, 'payments-svc');
  fs.mkdirSync(repoDir, { recursive: true });
  fs.writeFileSync(path.join(repoDir, 'config.properties'), 'aws.key=AKIAIOSFODNN7MOUNTED\n', 'utf8');

  const res = await runDailyCyberOrgScan({
    apps: [{ git_repo_url: repoDir, application_id: 'payments-mounted', org_unit: 'Payments' }],
    taskId: 'secret-hygiene',
    dataDir: snapshotDir,
    dbPath: mountedDbFile,
    snapshotDate: '2026-12-16',
    offline: true
  });

  assert.equal(res.paths.dbPath, path.resolve(mountedDbFile));
  assert.ok(fs.existsSync(mountedDbFile), 'SQLite DB must be created at the externally mounted --db-path');
  assert.equal(fs.existsSync(path.join(snapshotDir, 'foss-ledger.sqlite')), false, 'Default dataDir DB must NOT be created when explicit dbPath is outside dataDir');
  assert.ok(fs.existsSync(path.join(snapshotDir, 'snapshots', '2026-12-16', 'snapshot.json')));

  // 3. CLI query via explicit --db-path
  const cliExplicit = JSON.parse(
    execFileSync(
      process.execPath,
      [path.join(ROOT, 'harness', 'cli.mjs'), 'query', 'latest-by-app', '--db-path', mountedDbFile, '--task', 'secret-hygiene'],
      { encoding: 'utf8' }
    )
  );
  assert.equal(cliExplicit.totalApps, 1);
  assert.equal(cliExplicit.applications[0].applicationId, 'payments-mounted');

  // 4. CLI query via FOSS_LEDGER_DB_PATH env var (zero flags required!)
  const cliEnv = JSON.parse(
    execFileSync(
      process.execPath,
      [path.join(ROOT, 'harness', 'cli.mjs'), 'query', 'latest-by-app', '--task', 'secret-hygiene'],
      { encoding: 'utf8', env: { ...process.env, FOSS_LEDGER_DB_PATH: mountedDbFile } }
    )
  );
  assert.equal(cliEnv.totalApps, 1);
  assert.equal(cliEnv.applications[0].findings[0].findingId, 'SEC-AWS-KEY');

  // 5. Read-only MCP `foss_query` with explicit `dbPath`
  const mcpPath = path.join(ROOT, 'harness', 'mcp-server.mjs');
  const reqs = [
    JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05' } }),
    JSON.stringify({
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/call',
      params: { name: 'foss_query', arguments: { action: 'latest-by-app', dbPath: mountedDbFile, taskType: 'secret-hygiene' } }
    })
  ].join('\n') + '\n';
  const mcpOut = spawnSync(process.execPath, [mcpPath], {
    input: reqs,
    encoding: 'utf8',
    env: { ...process.env, FOSS_MCP_ROLE: 'reader' },
    timeout: 15000
  });
  assert.equal(mcpOut.status, 0, mcpOut.stderr);
  const lines = mcpOut.stdout.trim().split(/\r?\n/).map((l) => JSON.parse(l));
  const queried = JSON.parse(lines[1].result.content[0].text);
  assert.equal(queried.totalApps, 1);
  assert.equal(queried.applications[0].applicationId, 'payments-mounted');
});

test('v3-7: Internal Sonatype IQ Server-First intel triage resolves safe versions inside corporate network with 0 outbound OSV/NVD calls and targeted fallback', async () => {
  const tmp = mkTmp('foss-v3-internal-iq-triage-');
  const javaRepo = path.join(tmp, 'java-remit');
  const dataDir = path.join(tmp, 'cyber-ledger');
  const workRoot = path.join(tmp, 'workspaces');

  fs.cpSync(path.join(ROOT, 'examples', 'java-springboot-remittance'), javaRepo, {
    recursive: true,
    filter: (s) => !s.includes('.foss-remediator') && !s.includes('target')
  });
  fs.writeFileSync(
    path.join(javaRepo, 'Agent.md'),
    '# App Context\n- **Sonatype IQ Server:** https://iq.hkbank.internal/nexus-iq\n- **Sonatype IQ Stage:** build\n',
    'utf8'
  );

  // Mock internal corporate Sonatype IQ Server Component Remediation API v2
  const iqRequests = [];
  const mockIqFetch = async (url, init = {}) => {
    iqRequests.push({ url: String(url), method: init.method || 'GET', body: init.body || null });
    if (String(url).includes('/api/v2/applications?publicId=hk-remit-java')) {
      return {
        ok: true,
        status: 200,
        text: async () => JSON.stringify({ applications: [{ id: 'iq-internal-id-42', publicId: 'hk-remit-java' }] })
      };
    }
    if (String(url).includes('/api/v2/components/remediation/application/iq-internal-id-42')) {
      const parsedBody = init.body ? JSON.parse(init.body) : {};
      if (String(parsedBody.packageUrl || '').includes('commons-text')) {
        return {
          ok: true,
          status: 200,
          text: async () =>
            JSON.stringify({
              remediation: {
                versionChanges: [
                  {
                    type: 'next-no-violations',
                    data: { component: { componentIdentifier: { coordinates: { version: '1.10.0' } } } }
                  }
                ]
              }
            })
        };
      }
      // Simulate no IQ remediation available for snakeyaml -> triggers targeted fallback
      return {
        ok: true,
        status: 200,
        text: async () => JSON.stringify({ remediation: { versionChanges: [] } })
      };
    }
    return { ok: false, status: 404, text: async () => '{}' };
  };

  // Spy on external internet advisory fetch calls (OSV.dev / NVD / KEV / EPSS)
  const externalCalls = [];
  const mockExternalAdvisoryFetch = async (url, init = {}) => {
    externalCalls.push({ url: String(url), body: init.body ? String(init.body) : '' });
    if (String(url).includes('api.osv.dev')) {
      return {
        ok: true,
        status: 200,
        text: async () =>
          JSON.stringify({
            id: 'CVE-2022-1471',
            affected: [{ ranges: [{ events: [{ introduced: '0' }, { fixed: '2.0' }] }] }]
          })
      };
    }
    return { ok: false, status: 404, text: async () => '{}' };
  };

  // Direct unit check on queryIqComponentRemediation
  const remMap = await queryIqComponentRemediation({
    iqServerUrl: 'https://iq.hkbank.internal/nexus-iq',
    applicationId: 'hk-remit-java',
    components: [{ packageUrl: 'pkg:maven/org.apache.commons/commons-text@1.9' }],
    fetchImpl: mockIqFetch
  });
  assert.deepEqual(remMap.get('pkg:maven/org.apache.commons/commons-text@1.9').fixedVersions, ['1.10.0']);
  assert.equal(remMap.get('pkg:maven/org.apache.commons/commons-text@1.9').recommendedVersions.nextNoViolations, '1.10.0');

  // End-to-end daily org scan with offline=false, allowLiveAdvisory=true:
  // commons-text MUST be triaged 100% inside internal Sonatype IQ (0 external calls for commons-text / CVE-2022-42889)
  // snakeyaml (where IQ returned empty remediation) falls back cleanly to external OSV.dev
  iqRequests.length = 0;
  externalCalls.length = 0;

  const iqEvalMap = {
    'hk-remit-java': {
      reportId: 'rpt-internal-triage-1',
      reportHtmlUrl: 'https://iq.hkbank.internal/nexus-iq/ui/links/application/hk-remit-java/report/rpt-internal-triage-1',
      components: [
        {
          packageUrl: 'pkg:maven/org.apache.commons/commons-text@1.9',
          componentIdentifier: { format: 'maven', coordinates: { groupId: 'org.apache.commons', artifactId: 'commons-text', version: '1.9' } },
          securityData: { securityIssues: [{ reference: 'CVE-2022-42889', severity: 9.8 }] }
        },
        {
          packageUrl: 'pkg:maven/org.yaml/snakeyaml@1.33',
          componentIdentifier: { format: 'maven', coordinates: { groupId: 'org.yaml', artifactId: 'snakeyaml', version: '1.33' } },
          securityData: { securityIssues: [{ reference: 'CVE-2022-1471', severity: 9.8 }] }
        }
      ]
    }
  };

  const res = await runDailyCyberOrgScan({
    apps: [{ git_repo_url: 'https://github.hkbank.internal/payments/hk-remittance-service.git', application_id: 'hk-remit-java' }],
    repoMap: { 'https://github.hkbank.internal/payments/hk-remittance-service.git': javaRepo },
    dataDir,
    workRoot,
    snapshotDate: '2026-12-16',
    iqEvalMap,
    iqFetchImpl: mockIqFetch,
    advisoryFetchImpl: mockExternalAdvisoryFetch,
    allowLiveAdvisory: true,
    offline: false,
    baselineProbe: async () => ({ passed: true, exitCode: 0, output: 'baseline ok' }),
    postBuildProbe: async () => ({ passed: true, exitCode: 0, output: 'post-build ok' })
  });

  // Verify internal Sonatype IQ Component Remediation API was called
  assert.ok(iqRequests.some((r) => r.url.includes('/api/v2/applications?publicId=hk-remit-java')));
  assert.ok(iqRequests.some((r) => r.url.includes('/api/v2/components/remediation/application/iq-internal-id-42')));

  // Verify commons-text (CVE-2022-42889) resolved via internal Sonatype IQ with ZERO external internet calls!
  const commonsFinding = res.apps[0].cves.find((c) => c.cveId === 'CVE-2022-42889');
  assert.ok(commonsFinding, 'CVE-2022-42889 must be present');
  assert.equal(commonsFinding.advisoryStatus, 'INTERNAL_SONATYPE_IQ_VERIFIED');
  assert.equal(commonsFinding.targetVersion, '1.10.0');

  const externalForCommons = externalCalls.filter(
    (c) => c.url.includes('CVE-2022-42889') || c.body.includes('CVE-2022-42889') || c.body.includes('commons-text')
  );
  assert.equal(externalForCommons.length, 0, `Internal IQ-verified CVE must make 0 outbound external calls (saw: ${JSON.stringify(externalForCommons)})`);

  // Verify snakeyaml (CVE-2022-1471) fell back cleanly when IQ returned no remediation versions
  const snakeFinding = res.apps[0].cves.find((c) => c.cveId === 'CVE-2022-1471');
  assert.ok(snakeFinding, 'CVE-2022-1471 must be present');
  assert.notEqual(snakeFinding.advisoryStatus, 'INTERNAL_SONATYPE_IQ_VERIFIED');
  assert.ok(
    externalCalls.some((c) => c.url.includes('CVE-2022-1471')),
    'CVE lacking internal IQ fix versions must fall back cleanly to external OSV.dev lookup'
  );
});
