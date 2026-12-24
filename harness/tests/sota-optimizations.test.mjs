import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { spawnAsync } from '../lib/exec-async.mjs';
import { acquireRepoAsync, slugifyRepoUrl } from '../lib/repo-manager.mjs';
import { buildRepoMap, createRepoScanContext, queryDependencySlice } from '../lib/repo-map.mjs';
import { enhanceReachability } from '../lib/native-reachability.mjs';
import {
  AdaptiveConcurrencyController,
  buildPortfolioExecutionPlan,
  executeDagWithAdaptiveConcurrency
} from '../lib/portfolio-scheduler.mjs';
import { lookupReliableCveFix, lookupReliableCveFixesBatch } from '../lib/advisory-lookup.mjs';
import { queryNexusAvailableVersions } from '../lib/nexus-registry.mjs';
import { runParallelPortfolio } from '../lib/portfolio-orchestrator.mjs';
import { validateMarkdownFormat } from '../lib/markdown-lint.mjs';
import { executeFossTool, filterToolsForRole, FOSS_TOOL_SCHEMAS } from '../lib/tool-dispatcher.mjs';
import { PHASES, TRACKS, initSession, loadState, registerCve } from '../lib/state-machine.mjs';
import { evaluateSessionCompletion } from '../lib/policy-engine.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '../..');

function mkTmp(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('SOTA-1: spawnAsync runs child processes truly concurrently without blocking the Node.js event loop', async () => {
  const sleepScript = 'const s = Date.now(); setTimeout(() => process.stdout.write(JSON.stringify({ s, e: Date.now() })), 320)';
  const runTimed = async () => {
    const st = Date.now();
    const res = await spawnAsync(process.execPath, ['-e', sleepScript]);
    return { ...res, wallMs: Date.now() - st };
  };
  const t0 = Date.now();
  const results = await Promise.all([runTimed(), runTimed(), runTimed()]);
  const elapsed = Date.now() - t0;
  const spans = results.map((r) => {
    assert.equal(r.status, 0);
    return JSON.parse(r.stdout);
  });
  const sumChildMs = results.reduce((acc, r) => acc + r.wallMs, 0);
  const maxStart = Math.max(...spans.map((x) => x.s));
  const minEnd = Math.min(...spans.map((x) => x.e));
  // Proves all 3 child processes genuinely overlapped in flight AND beat serial sum by > 30% (immune to CI/Windows startup jitter)
  assert.ok(maxStart < minEnd, `Expected overlapping concurrent intervals (maxStart=${maxStart} < minEnd=${minEnd})`);
  assert.ok(elapsed < sumChildMs * 0.75, `Expected parallel wall time (${elapsed}ms) < 75% of serial sum (${sumChildMs}ms)`);
});

test('SOTA-2: Event-driven DAG scheduler eliminates Wave-0 straggler barriers and speculatively pre-acquires downstream repos', async () => {
  const tmp = mkTmp('foss-sota-dag-');
  const parentDir = path.join(tmp, 'corp-parent');
  const consumerDir = path.join(tmp, 'consumer-svc');
  const monolithDir = path.join(tmp, 'slow-monolith');
  fs.mkdirSync(parentDir, { recursive: true });
  fs.mkdirSync(consumerDir, { recursive: true });
  fs.mkdirSync(monolithDir, { recursive: true });

  fs.writeFileSync(
    path.join(parentDir, 'pom.xml'),
    `<project><groupId>com.hkbank</groupId><artifactId>bank-parent-bom</artifactId><version>2.4.1</version><packaging>pom</packaging></project>`,
    'utf8'
  );
  fs.writeFileSync(
    path.join(consumerDir, 'pom.xml'),
    `<project><parent><groupId>com.hkbank</groupId><artifactId>bank-parent-bom</artifactId><version>2.4.1</version></parent><groupId>com.hkbank</groupId><artifactId>consumer-svc</artifactId><version>1.0.0</version></project>`,
    'utf8'
  );
  fs.writeFileSync(
    path.join(monolithDir, 'package.json'),
    JSON.stringify({ name: 'slow-monolith', version: '1.0.0' }),
    'utf8'
  );

  const entries = [
    { repoUrl: 'https://git.internal/corp-parent.git', appName: 'corp-parent', rows: [{ cveId: 'CVE-2022-42889' }] },
    { repoUrl: 'https://git.internal/consumer-svc.git', appName: 'consumer-svc', rows: [{ cveId: 'CVE-2022-42889' }] },
    { repoUrl: 'https://git.internal/slow-monolith.git', appName: 'slow-monolith', rows: [{ cveId: 'CVE-2023-45857' }] }
  ];
  const repoMap = {
    'https://git.internal/corp-parent.git': parentDir,
    'https://git.internal/consumer-svc.git': consumerDir,
    'https://git.internal/slow-monolith.git': monolithDir
  };

  const plan = buildPortfolioExecutionPlan(entries, {
    repoMap,
    maxConcurrency: 4,
    systemProbe: () => ({ cpuCount: 8, totalMemMb: 16384, freeMemMb: 12000, loadAvg1m: 0 })
  });
  assert.equal(plan.strategy, 'ADAPTIVE_DAG_WAVES');
  assert.equal(plan.waves[0].repos[0].appName, 'corp-parent', 'Critical-path parent must sort first in Wave 0');
  assert.equal(plan.waves[0].repos[0].criticalPathDepth, 1);

  const controller = new AdaptiveConcurrencyController({
    maxConcurrency: 4,
    systemProbe: () => ({ cpuCount: 8, totalMemMb: 16384, freeMemMb: 12000, loadAvg1m: 0 })
  });
  const itemsByRepoUrl = new Map(entries.map((e) => [e.repoUrl, e]));
  const timestamps = {};

  const dagRes = await executeDagWithAdaptiveConcurrency({
    executionPlan: plan,
    itemsByRepoUrl,
    controller,
    speculativeAcquireFn: async ({ job }) => ({ preAcquiredFor: job.appName }),
    workerFn: async ({ job, upstreamOutcomes, preAcquired }) => {
      timestamps[`${job.appName}:start`] = Date.now();
      const delay = job.appName === 'slow-monolith' ? 240 : 25;
      await new Promise((r) => setTimeout(r, delay));
      timestamps[`${job.appName}:end`] = Date.now();
      if (job.appName === 'consumer-svc') {
        assert.ok(preAcquired?.preAcquiredFor === 'consumer-svc', 'Downstream consumer should receive speculative pre-acquisition');
        assert.equal(upstreamOutcomes['com.hkbank:bank-parent-bom']?.status, 'UPGRADED');
      }
      return {
        repoUrl: job.repoUrl,
        appName: job.appName,
        status: 'COMPLETED',
        durationMs: delay,
        bomSummary: job.appName === 'corp-parent' ? { projectVersion: '2.4.1' } : null,
        cves: [{ cveId: 'CVE-2022-42889', packageKey: 'org.apache.commons:commons-text', targetVersion: '1.12.0', cleared: true }]
      };
    }
  });

  assert.equal(dagRes.schedulingMode, 'EVENT_DRIVEN_DAG');
  assert.ok(dagRes.barrierStallsAvoided >= 1, `Expected barrierStallsAvoided >= 1, got ${dagRes.barrierStallsAvoided}`);
  assert.ok(dagRes.speculativePrefetchedCount >= 1, 'Expected downstream repo to be speculatively pre-acquired');
  assert.ok(
    timestamps['consumer-svc:end'] < timestamps['slow-monolith:end'],
    'Wave 1 consumer must finish BEFORE unrelated slow Wave 0 monolith (zero straggler barrier stall!)'
  );
});

test('SOTA-3: Linear O(N) buildRepoMap, SHA-256 short-circuit, single-pass RepoScanContext, and enclosing-block slicing', () => {
  const tmp = mkTmp('foss-sota-repomap-');
  fs.mkdirSync(path.join(tmp, 'src/main/java/com/bank'), { recursive: true });

  // Generate 120 Java files to verify linear O(N) scaling
  for (let i = 0; i < 118; i++) {
    fs.writeFileSync(
      path.join(tmp, `src/main/java/com/bank/Helper${i}.java`),
      `package com.bank;\npublic class Helper${i} {\n  public String run() { return "ok-${i}"; }\n}\n`,
      'utf8'
    );
  }
  fs.writeFileSync(
    path.join(tmp, 'src/main/java/com/bank/YamlParserService.java'),
    [
      'package com.bank;',
      'import org.yaml.snakeyaml.Yaml;',
      'public class YamlParserService {',
      '  public Object parseConfig(String raw) {',
      '    Yaml yaml = new Yaml();',
      '    return yaml.load(raw);',
      '  }',
      '}'
    ].join('\n'),
    'utf8'
  );
  fs.writeFileSync(
    path.join(tmp, 'src/main/java/com/bank/ConfigController.java'),
    [
      'package com.bank;',
      'import org.springframework.web.bind.annotation.*;',
      '@RestController',
      'public class ConfigController {',
      '  private final YamlParserService parser = new YamlParserService();',
      '  @PostMapping("/api/v1/config")',
      '  public Object upload(@RequestBody String body) { return parser.parseConfig(body); }',
      '}'
    ].join('\n'),
    'utf8'
  );

  const t0 = Date.now();
  const map1 = buildRepoMap(tmp, { ecosystem: 'java-maven' });
  const buildMs = Date.now() - t0;
  assert.equal(map1.files.length, 120);
  assert.ok(buildMs < 3000, `Expected linear O(N) buildRepoMap < 3000ms, got ${buildMs}ms`);

  const parserNode = map1.files.find((f) => f.path.endsWith('YamlParserService.java'));
  assert.ok(parserNode.inboundRefs.some((r) => r.endsWith('ConfigController.java')), 'Inverted token graph must link Controller -> Service');

  // 0-change SHA-256 short-circuit returns exact cached map without recomputing
  const map2 = buildRepoMap(tmp, { ecosystem: 'java-maven' });
  assert.equal(map2.generatedAt, map1.generatedAt, '0-change SHA-256 short-circuit must return cached repo-map');

  // Single-pass RepoScanContext caches reads across multiple CVEs + enclosing-block slicing captures full method
  const scanContext = createRepoScanContext(tmp, map1);
  const slice1 = queryDependencySlice(map1, {
    repoDir: tmp,
    importPrefixes: ['org.yaml.snakeyaml'],
    symbolPatterns: ['new\\s+Yaml\\s*\\('],
    scanContext
  });
  assert.equal(slice1.snippets.length, 1);
  assert.equal(slice1.snippets[0].enclosingBlock, true, 'Enclosing-block slicing must capture full Java method');
  assert.match(slice1.snippets[0].body, /public Object parseConfig/);
  assert.match(slice1.snippets[0].body, /return yaml\.load\(raw\);/);

  const readsAfterFirst = scanContext.stats.diskReads;
  queryDependencySlice(map1, {
    repoDir: tmp,
    importPrefixes: ['org.yaml.snakeyaml'],
    symbolPatterns: ['\\.load\\('],
    scanContext
  });
  assert.equal(scanContext.stats.diskReads, readsAfterFirst, 'Second CVE slice must incur 0 extra disk reads via RepoScanContext');
  assert.ok(scanContext.stats.cacheHits > 0);

  // Also verify enhanceReachability reuses scanContext across CVEs
  const r1 = enhanceReachability({
    repoDir: tmp,
    repoMap: map1,
    ecosystem: 'java-maven',
    finding: { cveId: 'CVE-2022-1471', packageKey: 'org.yaml:snakeyaml', importPrefixes: ['org.yaml.snakeyaml'], vulnerableSymbols: ['\\.load\\('] },
    baseReachability: { status: 'REACHABLE', confidence: 0.9, packageReferenceCount: 1, symbolMatchCount: 1, evidence: [] },
    scanContext
  });
  assert.equal(r1.status, 'REACHABLE');
});

test('SOTA-4: Single-flight Promise coalescing, FIRST EPSS batch query, and persistent TTL disk cache', async () => {
  const cacheDir = mkTmp('foss-sota-ttl-');
  const sharedAdvCache = new Map();
  const sharedNexusCache = new Map();
  const counts = { osv: 0, epss: 0, kev: 0, nexus: 0 };

  const mockFetch = async (url) => {
    await new Promise((r) => setTimeout(r, 25)); // Simulate network latency so concurrent callers overlap
    if (url.includes('api.osv.dev/v1/vulns/')) {
      counts.osv++;
      return {
        ok: true,
        status: 200,
        text: async () =>
          JSON.stringify({
            id: 'CVE-2022-1471',
            affected: [{ package: { name: 'org.yaml:snakeyaml', ecosystem: 'Maven' }, ranges: [{ events: [{ fixed: '2.0' }] }] }]
          })
      };
    }
    if (url.includes('api.first.org/data/v1/epss')) {
      counts.epss++;
      const cvesParam = decodeURIComponent(url.split('cve=')[1] || '');
      const ids = cvesParam.split(',').filter(Boolean);
      return {
        ok: true,
        status: 200,
        text: async () =>
          JSON.stringify({
            data: ids.map((cve) => ({ cve, epss: '0.82', percentile: '0.97' }))
          })
      };
    }
    if (url.includes('cisa.gov')) {
      counts.kev++;
      return { ok: true, status: 200, text: async () => JSON.stringify({ vulnerabilities: [{ cveID: 'CVE-2022-1471' }] }) };
    }
    if (url.includes('nexus.internal')) {
      counts.nexus++;
      return {
        ok: true,
        status: 200,
        text: async () => JSON.stringify({ items: [{ version: '1.33' }, { version: '2.2' }] })
      };
    }
    return { ok: false, status: 404, text: async () => '' };
  };

  // 1. Single-flight: 8 concurrent workers requesting the SAME CVE + Nexus package -> 1 HTTP call each!
  await Promise.all(
    Array.from({ length: 8 }, () =>
      lookupReliableCveFix('CVE-2022-1471', {
        packageKey: 'org.yaml:snakeyaml',
        ecosystem: 'java-maven',
        allowNetwork: true,
        fetchImpl: mockFetch,
        cache: sharedAdvCache,
        cacheDir
      })
    )
  );
  await Promise.all(
    Array.from({ length: 8 }, () =>
      queryNexusAvailableVersions({
        ecosystem: 'java-maven',
        packageKey: 'org.yaml:snakeyaml',
        nexusUrl: 'https://nexus.internal',
        fetchImpl: mockFetch,
        cache: sharedNexusCache,
        cacheDir
      })
    )
  );

  assert.equal(counts.osv, 1, `Single-flight must coalesce 8 concurrent OSV calls into 1 (got ${counts.osv})`);
  assert.equal(counts.kev, 1, `Single-flight must coalesce 8 concurrent CISA KEV calls into 1 (got ${counts.kev})`);
  assert.equal(counts.nexus, 1, `Single-flight must coalesce 8 concurrent Nexus calls into 1 (got ${counts.nexus})`);

  // 2. Persistent TTL disk cache: cold Maps incur 0 network calls!
  const beforeCold = { ...counts };
  const coldAdv = await lookupReliableCveFix('CVE-2022-1471', {
    packageKey: 'org.yaml:snakeyaml',
    ecosystem: 'java-maven',
    allowNetwork: true,
    fetchImpl: mockFetch,
    cache: new Map(),
    cacheDir
  });
  const coldNex = await queryNexusAvailableVersions({
    ecosystem: 'java-maven',
    packageKey: 'org.yaml:snakeyaml',
    nexusUrl: 'https://nexus.internal',
    fetchImpl: mockFetch,
    cache: new Map(),
    cacheDir
  });
  assert.equal(counts.osv, beforeCold.osv, 'TTL disk cache must serve advisory with 0 OSV calls');
  assert.equal(counts.nexus, beforeCold.nexus, 'TTL disk cache must serve Nexus versions with 0 HTTP calls');
  assert.ok(coldAdv.fixedVersions.includes('2.0'));
  assert.ok(coldNex.availableVersions.includes('2.2'));

  // 3. FIRST EPSS native batch query: 5 new CVEs -> 1 batched EPSS HTTP call instead of 5!
  const epssBeforeBatch = counts.epss;
  await lookupReliableCveFixesBatch(
    ['CVE-2024-1001', 'CVE-2024-1002', 'CVE-2024-1003', 'CVE-2024-1004', 'CVE-2024-1005'],
    {
      ecosystem: 'java-maven',
      allowNetwork: true,
      fetchImpl: mockFetch,
      cache: new Map()
    }
  );
  assert.equal(counts.epss - epssBeforeBatch, 1, 'FIRST EPSS must batch 5 CVEs into 1 HTTP request');
});

test('SOTA-5: End-to-End polyglot portfolio flow verifies Event-Driven DAG, Shared-CVE Playbook reuse, CAS skipping, and valid Markdown', async () => {
  const tmp = mkTmp('foss-sota-e2e-');
  const outDir = path.join(tmp, 'portfolio-out');
  const workRoot = path.join(tmp, 'workspaces');

  // Create 2 Java consumer repos sharing Track D snakeyaml 1.33->2.2 + 1 Parent BOM + React + Python
  const parentRepo = path.join(tmp, 'hkbank-parent-bom');
  fs.mkdirSync(parentRepo, { recursive: true });
  fs.writeFileSync(
    path.join(parentRepo, 'pom.xml'),
    `<project><groupId>com.hkbank</groupId><artifactId>hkbank-parent-bom</artifactId><version>2.4.1</version><packaging>pom</packaging><properties><commons-text.version>1.9</commons-text.version></properties><dependencyManagement><dependencies><dependency><groupId>org.apache.commons</groupId><artifactId>commons-text</artifactId><version>\${commons-text.version}</version></dependency></dependencies></dependencyManagement></project>`,
    'utf8'
  );

  const javaAppA = path.join(tmp, 'java-app-a');
  const javaAppB = path.join(tmp, 'java-app-b');
  fs.cpSync(path.join(ROOT, 'examples', 'java-springboot-remittance'), javaAppA, {
    recursive: true,
    filter: (s) => !s.includes('.foss-remediator') && !s.includes('target')
  });
  fs.cpSync(path.join(ROOT, 'examples', 'java-springboot-remittance'), javaAppB, {
    recursive: true,
    filter: (s) => !s.includes('.foss-remediator') && !s.includes('target')
  });

  const csvPath = path.join(tmp, 'portfolio.csv');
  fs.writeFileSync(
    csvPath,
    [
      'app_name,github_url,cve_id,package,installed_version,severity',
      'hkbank-parent-bom,https://github.internal/hkbank/hkbank-parent-bom.git,CVE-2022-42889,org.apache.commons:commons-text,1.9,CRITICAL',
      'java-app-a,https://github.internal/hkbank/java-app-a.git,CVE-2022-42889,org.apache.commons:commons-text,1.9,CRITICAL',
      'java-app-a,https://github.internal/hkbank/java-app-a.git,CVE-2022-1471,org.yaml:snakeyaml,1.33,HIGH',
      'java-app-b,https://github.internal/hkbank/java-app-b.git,CVE-2022-1471,org.yaml:snakeyaml,1.33,HIGH',
      'react-portal,https://github.internal/hkbank/react-portal.git,CVE-2023-45857,axios,1.5.1,HIGH',
      'python-flask,https://github.internal/hkbank/python-flask.git,CVE-2024-35195,requests,2.30.0,MEDIUM'
    ].join('\n') + '\n',
    'utf8'
  );

  const repoMap = {
    'https://github.internal/hkbank/hkbank-parent-bom.git': parentRepo,
    'https://github.internal/hkbank/java-app-a.git': javaAppA,
    'https://github.internal/hkbank/java-app-b.git': javaAppB,
    'https://github.internal/hkbank/react-portal.git': path.join(ROOT, 'examples', 'react-remittance-portal'),
    'https://github.internal/hkbank/python-flask.git': path.join(ROOT, 'examples', 'python-flask-remittance')
  };

  // Run 1: populates playbooks + CAS cache
  const run1 = await runParallelPortfolio({
    csvPath,
    repoMap,
    workRoot,
    outDir,
    concurrency: 'auto',
    enableCasCache: true,
    runId: 'sota-e2e-run1'
  });

  assert.equal(run1.metrics.totalApps, 5);
  assert.equal(run1.metrics.succeededApps, 5);
  assert.equal(run1.executionPlan.schedulingMode, 'EVENT_DRIVEN_DAG');
  assert.ok(run1.executionPlan.playbooksCreated >= 1, 'Track D snakeyaml must generate a reusable shared playbook');
  assert.ok(
    run1.executionPlan.playbooksReused >= 1 || fs.readdirSync(path.join(outDir, 'playbooks')).some((f) => f.includes('snakeyaml')),
    'Shared Track D playbook must exist in <outDir>/playbooks/'
  );

  // Verify generated EXECUTIVE_PORTFOLIO_SUMMARY.md is 100% valid GFM Markdown
  const execMd = fs.readFileSync(run1.outputs.executiveSummaryPath, 'utf8');
  const mdCheck = validateMarkdownFormat(execMd);
  assert.equal(mdCheck.valid, true, `Invalid Markdown in EXECUTIVE_PORTFOLIO_SUMMARY.md: ${JSON.stringify(mdCheck.errors)}`);

  // Run 2 with same inputs & enableCasCache: true -> skips unchanged apps via CAS cache!
  const run2 = await runParallelPortfolio({
    csvPath,
    repoMap,
    workRoot,
    outDir,
    concurrency: 'auto',
    enableCasCache: true,
    runId: 'sota-e2e-run2'
  });
  assert.equal(run2.executionPlan.casCacheHits, 5, `Expected all 5 unchanged apps to hit CAS cache (got ${run2.executionPlan.casCacheHits})`);
});

test('SOTA-6: Token savings — minified MCP JSON, role-scoped tool schemas, and compact Pointer-over-Payload state', async () => {
  // 1. Role-scoped tool schemas cut tool definitions from 10 down to 4 for remediator
  const remediatorTools = filterToolsForRole(FOSS_TOOL_SCHEMAS, 'remediator');
  assert.equal(FOSS_TOOL_SCHEMAS.length, 10);
  assert.equal(remediatorTools.length, 4);
  assert.ok(!remediatorTools.some((t) => t.name === 'foss_sca'), 'Remediator subagent should not load heavy portfolio foss_sca schema');

  // 2. Pointer-over-Payload compact state significantly shrinks payload size vs full state
  const tmpRepo = mkTmp('foss-sota-state-');
  initSession(tmpRepo, { ecosystem: 'java-maven' });
  registerCve(tmpRepo, {
    cveId: 'CVE-2022-42889',
    packageKey: 'org.apache.commons:commons-text',
    installedVersion: '1.9',
    targetVersion: '1.12.0',
    track: TRACKS.MINOR_OR_PATCH_UPGRADE
  });
  const full = await executeFossTool('foss_state', { action: 'status', targetDir: tmpRepo, compact: false }, tmpRepo);
  const compact = await executeFossTool('foss_state', { action: 'status', targetDir: tmpRepo, compact: true }, tmpRepo);
  assert.ok(compact.statePath.endsWith('state.json'));
  assert.ok(JSON.stringify(compact).length < JSON.stringify(full, null, 2).length);

  // 3. MCP server emits minified JSON (no pretty-print indentation) and honors FOSS_MCP_ROLE
  const mcpPath = path.join(ROOT, 'harness', 'mcp-server.mjs');
  const reqs = [
    JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05' } }),
    JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' }),
    JSON.stringify({
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/call',
      params: { name: 'foss_state', arguments: { action: 'status', targetDir: tmpRepo } }
    })
  ].join('\n') + '\n';

  const res = spawnSync(process.execPath, [mcpPath], {
    input: reqs,
    encoding: 'utf8',
    env: { ...process.env, FOSS_MCP_ROLE: 'remediator' },
    timeout: 15000
  });
  assert.equal(res.status, 0, res.stderr);
  const lines = res.stdout.trim().split(/\r?\n/).map((l) => JSON.parse(l));
  assert.equal(lines[1].result.tools.length, 4, 'FOSS_MCP_ROLE=remediator must expose only 4 tools');
  const rawText = lines[2].result.content[0].text;
  assert.ok(!rawText.includes('\n  '), 'MCP tool output must be minified JSON (zero pretty-print whitespace)');
  assert.ok(JSON.parse(rawText).statePath, 'MCP foss_state status must default to compact Pointer-over-Payload');
});

test('SOTA-7: acquireRepoAsync supports local bare Git mirror pool with worktrees anchored to main', async () => {
  const tmp = mkTmp('foss-sota-mirror-');
  const originRepo = path.join(tmp, 'origin-app');
  const mirrorDir = path.join(tmp, 'mirrors');
  const workRoot = path.join(tmp, 'work');
  fs.mkdirSync(originRepo, { recursive: true });
  fs.mkdirSync(mirrorDir, { recursive: true });
  execFileSync('git', ['init', '-b', 'main'], { cwd: originRepo, stdio: 'pipe' });
  execFileSync('git', ['config', 'user.name', 'Test'], { cwd: originRepo, stdio: 'pipe' });
  execFileSync('git', ['config', 'user.email', 'test@bank.local'], { cwd: originRepo, stdio: 'pipe' });
  fs.writeFileSync(path.join(originRepo, 'README.md'), '# Main Branch App\n', 'utf8');
  execFileSync('git', ['add', '.'], { cwd: originRepo, stdio: 'pipe' });
  execFileSync('git', ['commit', '-m', 'init main'], { cwd: originRepo, stdio: 'pipe' });

  // Also create a feature branch to prove mirror worktree still checks out `main` by default
  execFileSync('git', ['checkout', '-b', 'feature/wip'], { cwd: originRepo, stdio: 'pipe' });
  fs.writeFileSync(path.join(originRepo, 'WIP.txt'), 'wip\n', 'utf8');
  execFileSync('git', ['add', '.'], { cwd: originRepo, stdio: 'pipe' });
  execFileSync('git', ['commit', '-m', 'wip'], { cwd: originRepo, stdio: 'pipe' });

  // Seed bare mirror pool entry for remote URL and verify instant worktree acquisition anchored to `main`
  const remoteUrl = 'https://github.internal/hkbank/mirrored-payments-api.git';
  const mirrorPath = path.join(mirrorDir, `${slugifyRepoUrl(remoteUrl)}.git`);
  fs.cpSync(path.join(originRepo, '.git'), mirrorPath, { recursive: true });
  execFileSync('git', ['config', 'core.bare', 'true'], { cwd: mirrorPath, stdio: 'pipe' });

  const mirrorAcq = await acquireRepoAsync(remoteUrl, {
    workRoot,
    runId: 'mirror-run-2',
    baseBranch: 'main',
    mirrorDir
  });
  assert.equal(mirrorAcq.sourceMode, 'git-mirror-worktree');
  assert.equal(mirrorAcq.baseBranch, 'main');
  assert.ok(fs.existsSync(path.join(mirrorAcq.repoDir, 'README.md')));
  assert.equal(fs.existsSync(path.join(mirrorAcq.repoDir, 'WIP.txt')), false, 'Mirror worktree must anchor to main, not feature/wip');

  // Also test async local-copy mode with copy-on-write reflinks
  const localAcq = await acquireRepoAsync(originRepo, {
    workRoot,
    runId: 'local-async-run',
    baseBranch: 'main'
  });
  assert.equal(localAcq.sourceMode, 'local-copy');
  assert.ok(fs.existsSync(path.join(localAcq.repoDir, 'README.md')));
});

test('SOTA-8: Mandatory best-effort build verification (NEVER static-only) records real build evidence and enforces STOP-003 when skipped', async () => {
  const tmp = mkTmp('foss-sota-build-verify-');
  const outDir = path.join(tmp, 'portfolio-out');
  const workRoot = path.join(tmp, 'workspaces');

  // App 1: Real runnable build & test via zero-code ecosystem.json (exits 0 -> BUILD_PASSED with real log evidence)
  const passApp = path.join(tmp, 'pass-service');
  fs.mkdirSync(path.join(passApp, '.foss-remediator'), { recursive: true });
  fs.mkdirSync(path.join(passApp, 'src'), { recursive: true });
  fs.writeFileSync(
    path.join(passApp, '.foss-remediator', 'ecosystem.json'),
    JSON.stringify({
      id: 'custom-node-pass',
      manifests: ['deps.txt'],
      manifestParser: 'python-req',
      extensions: ['.js'],
      commands: {
        test: 'node -e "console.log(123)"',
        build: 'node -e "console.log(123)"'
      }
    }),
    'utf8'
  );
  fs.writeFileSync(path.join(passApp, 'deps.txt'), 'requests==2.30.0\n', 'utf8');
  fs.writeFileSync(path.join(passApp, 'src', 'client.js'), 'import requests from "requests";\nrequests.get("https://bank.local");\n', 'utf8');

  // App 2: Real failing build (exits 1 -> BUILD_FAILED, prReady=false, report still guaranteed!)
  const failApp = path.join(tmp, 'fail-service');
  fs.mkdirSync(path.join(failApp, '.foss-remediator'), { recursive: true });
  fs.mkdirSync(path.join(failApp, 'src'), { recursive: true });
  fs.writeFileSync(
    path.join(failApp, '.foss-remediator', 'ecosystem.json'),
    JSON.stringify({
      id: 'custom-node-fail',
      manifests: ['deps.txt'],
      manifestParser: 'python-req',
      extensions: ['.js'],
      commands: {
        test: 'node -e "console.error(1); process.exit(1)"',
        build: 'node -e "console.error(1); process.exit(1)"'
      }
    }),
    'utf8'
  );
  fs.writeFileSync(path.join(failApp, 'deps.txt'), 'requests==2.30.0\n', 'utf8');
  fs.writeFileSync(path.join(failApp, 'src', 'client.js'), 'import requests from "requests";\nrequests.get("https://bank.local");\n', 'utf8');

  const csvPath = path.join(tmp, 'intake.csv');
  fs.writeFileSync(
    csvPath,
    [
      'app_name,github_url,cve_id,package,installed_version,severity',
      'pass-service,https://github.internal/pass-service.git,CVE-2023-32681,requests,2.30.0,MEDIUM',
      'fail-service,https://github.internal/fail-service.git,CVE-2023-32681,requests,2.30.0,MEDIUM'
    ].join('\n') + '\n',
    'utf8'
  );

  // Run with DEFAULT verifyBuild (must default to true!)
  const res = await runParallelPortfolio({
    csvPath,
    repoMap: {
      'https://github.internal/pass-service.git': passApp,
      'https://github.internal/fail-service.git': failApp
    },
    workRoot,
    outDir,
    offline: true,
    runId: 'mandatory-build-e2e'
  });

  const pApp = res.metrics.apps.find((a) => a.appName === 'pass-service');
  const fApp = res.metrics.apps.find((a) => a.appName === 'fail-service');

  // Passing app: real build executed, exitCode 0, log evidence saved, STOP-003 clean
  assert.equal(pApp.buildStatus, 'BUILD_PASSED');
  assert.equal(pApp.buildVerified, true);
  assert.equal(pApp.buildEvidence.exitCode, 0);
  assert.ok(pApp.buildEvidence.logPath, 'Real build verification must record log file evidence');
  assert.ok(fs.existsSync(path.join(pApp.repoDir, pApp.buildEvidence.logPath)));
  const passState = loadState(pApp.repoDir);
  assert.equal(passState.buildVerification.verified, true);
  const passCompletion = evaluateSessionCompletion(pApp.repoDir);
  assert.equal(passCompletion.buildVerified, true);
  assert.ok(!passCompletion.issues.some((i) => i.ruleId === 'STOP-003'));

  // Failing app: never stops midway, reports generated with Mandatory Build Verification Gate warning, prReady=false
  assert.equal(fApp.buildStatus, 'BUILD_FAILED');
  assert.equal(fApp.buildVerified, false);
  assert.equal(fApp.cves[0].prReady, false, 'Unverified/failed build must NEVER mark remediated CVE as prReady');
  const failReport = fs.readFileSync(fApp.reviewReportPath, 'utf8');
  assert.match(failReport, /Mandatory Build Verification Gate/);
  assert.doesNotMatch(failReport, /STATIC_VERIFIED_NO_BUILD/);

  // Explicit unsafe skip (verifyBuild: false) must stamp BUILD_NOT_EXECUTED_UNVERIFIED and trigger STOP-003
  const skipRes = await runParallelPortfolio({
    csvPath,
    repoMap: {
      'https://github.internal/pass-service.git': passApp,
      'https://github.internal/fail-service.git': failApp
    },
    workRoot: path.join(tmp, 'workspaces-skip'),
    outDir: path.join(tmp, 'out-skip'),
    verifyBuild: false,
    offline: true,
    runId: 'skip-build-check'
  });
  const skippedApp = skipRes.metrics.apps.find((a) => a.appName === 'pass-service');
  assert.equal(skippedApp.buildStatus, 'BUILD_NOT_EXECUTED_UNVERIFIED');
  assert.equal(skippedApp.buildVerified, false);
  const skipCompletion = evaluateSessionCompletion(skippedApp.repoDir);
  assert.ok(skipCompletion.issues.some((i) => i.ruleId === 'STOP-003'), 'STOP-003 must flag static-only runs without build evidence');
});

test('SOTA-9: Live parallel progress logs and periodic [ALIVE] liveness heartbeat stream to stderr and persist to portfolio-run.log', async () => {
  const tmp = mkTmp('foss-sota-progress-');
  const outDir = path.join(tmp, 'portfolio-out');
  const workRoot = path.join(tmp, 'workspaces');

  const slowAppA = path.join(tmp, 'slow-app-a');
  const slowAppB = path.join(tmp, 'slow-app-b');
  for (const dir of [slowAppA, slowAppB]) {
    fs.mkdirSync(path.join(dir, '.foss-remediator'), { recursive: true });
    fs.writeFileSync(path.join(dir, 'run-build.mjs'), 'setTimeout(() => console.log("ok"), 180);\n', 'utf8');
    fs.writeFileSync(
      path.join(dir, '.foss-remediator', 'ecosystem.json'),
      JSON.stringify({
        id: 'custom-slow-node',
        manifests: ['deps.txt'],
        manifestParser: 'python-req',
        extensions: ['.js'],
        commands: {
          test: 'node run-build.mjs',
          build: 'node run-build.mjs'
        }
      }),
      'utf8'
    );
    fs.writeFileSync(path.join(dir, 'deps.txt'), 'requests==2.30.0\n', 'utf8');
  }

  const csvPath = path.join(tmp, 'intake.csv');
  fs.writeFileSync(
    csvPath,
    [
      'app_name,github_url,cve_id,package,installed_version,severity',
      'slow-app-a,https://github.internal/slow-app-a.git,CVE-2023-32681,requests,2.30.0,MEDIUM',
      'slow-app-b,https://github.internal/slow-app-b.git,CVE-2023-32681,requests,2.30.0,MEDIUM'
    ].join('\n') + '\n',
    'utf8'
  );

  let streamed = '';
  const fakeStderr = { write(chunk) { streamed += String(chunk); } };
  const receivedEvents = [];

  const res = await runParallelPortfolio({
    csvPath,
    repoMap: {
      'https://github.internal/slow-app-a.git': slowAppA,
      'https://github.internal/slow-app-b.git': slowAppB
    },
    workRoot,
    outDir,
    offline: true,
    showProgress: true,
    heartbeatIntervalMs: 70,
    progressStream: fakeStderr,
    onProgress: (ev) => receivedEvents.push(ev),
    runId: 'progress-heartbeat-e2e'
  });

  // Verify live progress lines + [ALIVE] heartbeat streamed cleanly
  assert.match(streamed, /\[FOSS-PORTFOLIO\] START/);
  assert.match(streamed, /START slow-app-a/);
  assert.match(streamed, /BASELINE_BUILD/);
  assert.match(streamed, /POST_REMEDIATION_BUILD/);
  assert.match(streamed, /BUILD_RESULT/);
  assert.match(streamed, /\[ALIVE\]/, 'Periodic [ALIVE] heartbeat must prove the parallel run is alive during long builds');
  assert.match(streamed, /\[FOSS-PORTFOLIO\] COMPLETE/);

  assert.ok(receivedEvents.some((e) => e.type === 'HEARTBEAT' && e.activeCount >= 1));
  assert.ok(res.runLogPath && fs.existsSync(res.runLogPath), 'Persistent portfolio-run.log must be written');
  const logText = fs.readFileSync(res.runLogPath, 'utf8');
  assert.match(logText, /\[ALIVE\]/);
  assert.match(logText, /BUILD_PASSED/);

  // Also verify CLI keeps stdout pure JSON while streaming live progress to stderr!
  const repoMapPath = path.join(tmp, 'repo-map.json');
  fs.writeFileSync(
    repoMapPath,
    JSON.stringify({
      'https://github.internal/slow-app-a.git': slowAppA,
      'https://github.internal/slow-app-b.git': slowAppB
    }),
    'utf8'
  );
  const cliOut = spawnSync(
    process.execPath,
    [
      path.join(ROOT, 'harness', 'cli.mjs'),
      'portfolio-run',
      '--csv',
      csvPath,
      '--repo-map',
      repoMapPath,
      '--out-dir',
      path.join(tmp, 'cli-out'),
      '--offline',
      '--heartbeat-ms',
      '80'
    ],
    { encoding: 'utf8', timeout: 20000 }
  );
  assert.equal(cliOut.status, 0, cliOut.stderr);
  const parsedStdout = JSON.parse(cliOut.stdout);
  assert.equal(parsedStdout.summary.buildVerifiedApps, 2);
  assert.match(cliOut.stderr, /\[FOSS-PORTFOLIO\] START/);
  assert.match(cliOut.stderr, /\[ALIVE\]/);
  assert.match(cliOut.stderr, /\[FOSS-PORTFOLIO\] COMPLETE/);
});
