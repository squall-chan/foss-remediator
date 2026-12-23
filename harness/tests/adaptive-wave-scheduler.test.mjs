import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import { validateMarkdownFormat } from '../lib/markdown-lint.mjs';
import { runParallelPortfolio } from '../lib/portfolio-orchestrator.mjs';
import {
  AdaptiveConcurrencyController,
  buildPortfolioExecutionPlan,
  computeAdaptiveConcurrencyFromHeadroom,
  executeWaveWithAdaptiveConcurrency
} from '../lib/portfolio-scheduler.mjs';
import { acquireRepo } from '../lib/repo-manager.mjs';

function makeTmpDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function writeMavenRepo(dir, pomXml, javaCode = null) {
  fs.mkdirSync(path.join(dir, 'src', 'main', 'java', 'com', 'hkbank', 'app'), { recursive: true });
  fs.writeFileSync(path.join(dir, 'pom.xml'), pomXml, 'utf8');
  if (javaCode) {
    fs.writeFileSync(path.join(dir, 'src', 'main', 'java', 'com', 'hkbank', 'app', 'App.java'), javaCode, 'utf8');
  }
}

test('buildPortfolioExecutionPlan partitions 3-tier Parent/BOM DAG into waves while keeping independent polyglot apps in Wave 0', () => {
  const root = makeTmpDir('foss-dag-waves-');
  const baseParent = path.join(root, 'hkbank-base-parent');
  const payParent = path.join(root, 'hkbank-payments-parent');
  const remitSvc = path.join(root, 'hk-remittance-service');
  const fxSvc = path.join(root, 'hk-fx-service');
  const reactPortal = path.join(root, 'hk-react-portal');

  writeMavenRepo(
    baseParent,
    `<project>
  <groupId>com.hkbank.platform</groupId>
  <artifactId>hkbank-base-parent</artifactId>
  <version>2.4.1</version>
  <packaging>pom</packaging>
</project>`
  );
  writeMavenRepo(
    payParent,
    `<project>
  <parent>
    <groupId>com.hkbank.platform</groupId>
    <artifactId>hkbank-base-parent</artifactId>
    <version>2.4.1</version>
    <relativePath/>
  </parent>
  <groupId>com.hkbank.payments</groupId>
  <artifactId>hkbank-payments-parent</artifactId>
  <version>1.2.0</version>
  <packaging>pom</packaging>
</project>`
  );
  writeMavenRepo(
    remitSvc,
    `<project>
  <parent>
    <groupId>com.hkbank.payments</groupId>
    <artifactId>hkbank-payments-parent</artifactId>
    <version>1.2.0</version>
    <relativePath/>
  </parent>
  <groupId>com.hkbank.payments</groupId>
  <artifactId>hk-remittance-service</artifactId>
  <version>1.0.0</version>
</project>`
  );
  writeMavenRepo(
    fxSvc,
    `<project>
  <parent>
    <groupId>com.hkbank.platform</groupId>
    <artifactId>hkbank-base-parent</artifactId>
    <version>2.4.1</version>
    <relativePath/>
  </parent>
  <groupId>com.hkbank.fx</groupId>
  <artifactId>hk-fx-service</artifactId>
  <version>1.0.0</version>
</project>`
  );
  fs.mkdirSync(reactPortal, { recursive: true });
  fs.writeFileSync(
    path.join(reactPortal, 'package.json'),
    JSON.stringify({ name: 'hk-react-portal', version: '1.0.0', dependencies: { react: '18.2.0' } }, null, 2),
    'utf8'
  );

  const repoMap = {
    'https://git/hkbank-base-parent': baseParent,
    'https://git/hkbank-payments-parent': payParent,
    'https://git/hk-remittance-service': remitSvc,
    'https://git/hk-fx-service': fxSvc,
    'https://git/hk-react-portal': reactPortal
  };
  const entries = Object.keys(repoMap).map((url) => ({ repoUrl: url, appName: url.split('/').pop() }));

  const plan = buildPortfolioExecutionPlan(entries, { repoMap, maxConcurrency: 4, verifyBuild: true });
  assert.equal(plan.strategy, 'ADAPTIVE_DAG_WAVES');
  assert.equal(plan.totalWaves, 3);
  assert.equal(plan.totalDependencyEdges, 3);
  assert.equal(plan.cycleWarnings.length, 0);

  // Wave 0: base parent AND unrelated React portal run concurrently!
  const w0Names = plan.waves[0].repos.map((r) => r.appName);
  assert.deepEqual(w0Names, ['hkbank-base-parent', 'hk-react-portal']);

  // Wave 1: payments-parent & fx-service (both Maven -> verifyBuild caps concurrency at 2!)
  const w1Names = plan.waves[1].repos.map((r) => r.appName);
  assert.deepEqual(w1Names, ['hkbank-payments-parent', 'hk-fx-service']);
  assert.equal(plan.waves[1].recommendedConcurrency, 2);

  // Wave 2: remittance-service (grandchild of base-parent via payments-parent)
  const w2Names = plan.waves[2].repos.map((r) => r.appName);
  assert.deepEqual(w2Names, ['hk-remittance-service']);
});

test('buildPortfolioExecutionPlan detects cyclic intra-portfolio dependencies and breaks weakest edge without deadlocking', () => {
  const root = makeTmpDir('foss-dag-cycle-');
  const libA = path.join(root, 'lib-a');
  const libB = path.join(root, 'lib-b');

  writeMavenRepo(
    libA,
    `<project>
  <groupId>com.hkbank</groupId>
  <artifactId>lib-a</artifactId>
  <version>1.0.0</version>
  <dependencies>
    <dependency><groupId>com.hkbank</groupId><artifactId>lib-b</artifactId><version>1.0.0</version></dependency>
  </dependencies>
</project>`
  );
  writeMavenRepo(
    libB,
    `<project>
  <groupId>com.hkbank</groupId>
  <artifactId>lib-b</artifactId>
  <version>1.0.0</version>
  <dependencies>
    <dependency><groupId>com.hkbank</groupId><artifactId>lib-a</artifactId><version>1.0.0</version></dependency>
  </dependencies>
</project>`
  );

  const repoMap = { 'https://git/lib-a': libA, 'https://git/lib-b': libB };
  const plan = buildPortfolioExecutionPlan(
    [
      { repoUrl: 'https://git/lib-a', appName: 'lib-a' },
      { repoUrl: 'https://git/lib-b', appName: 'lib-b' }
    ],
    { repoMap, maxConcurrency: 4 }
  );

  assert.equal(plan.totalRepos, 2);
  assert.equal(plan.cycleWarnings.length, 1);
  assert.equal(plan.brokenCycleEdges.length, 1);
  const allScheduled = plan.waves.flatMap((w) => w.repos.map((r) => r.appName)).sort();
  assert.deepEqual(allScheduled, ['lib-a', 'lib-b']);
});

test('AdaptiveConcurrencyController throttles down on failures (AIMD) and ramps back up on healthy completions', async () => {
  const controller = new AdaptiveConcurrencyController({ maxConcurrency: 4 });
  assert.equal(controller.currentLimit, 4);

  const items = [
    { appName: 'a1', fail: true },
    { appName: 'a2', fail: false },
    { appName: 'a3', fail: false },
    { appName: 'a4', fail: false },
    { appName: 'a5', fail: false }
  ];

  // Force sequential-ish timing so failure triggers throttle-down before remaining ramp up
  const results = await executeWaveWithAdaptiveConcurrency(
    items,
    async (item) => {
      if (item.fail) {
        return { appName: item.appName, status: 'FAILED', error: 'Nexus 429 throttle', cves: [] };
      }
      await new Promise((r) => setTimeout(r, 10));
      return { appName: item.appName, status: 'COMPLETED', durationMs: 10, cves: [] };
    },
    controller
  );

  assert.equal(results.length, 5);
  const summary = controller.getSummary();
  assert.equal(summary.throttleDownCount, 1);
  assert.ok(summary.rampUpCount >= 1, 'Controller should ramp back up after consecutive successes');
  assert.ok(summary.finalConcurrency >= 3);
});

test('E2E Cross-Wave Propagation (Upgraded Path): Wave 0 parent repo fix propagates version 2.4.2 to Wave 1 consumer and subsumes child CVE', async () => {
  const base = makeTmpDir('foss-wave-upgrade-e2e-');
  const parentRepo = path.join(base, 'hkbank-spring-boot-parent');
  const consumerRepo = path.join(base, 'hk-remittance-service');
  const outDir = path.join(base, 'out');

  writeMavenRepo(
    parentRepo,
    `<?xml version="1.0" encoding="UTF-8"?>
<project>
  <groupId>com.hkbank.platform</groupId>
  <artifactId>hkbank-spring-boot-parent</artifactId>
  <version>2.4.1</version>
  <packaging>pom</packaging>
  <properties>
    <java.version>17</java.version>
  </properties>
  <dependencies>
    <dependency>
      <groupId>org.apache.commons</groupId>
      <artifactId>commons-text</artifactId>
      <version>1.9</version>
    </dependency>
  </dependencies>
</project>`,
    `package com.hkbank.app;
import org.apache.commons.text.StringSubstitutor;
public class App { public String fmt(String s) { return StringSubstitutor.createInterpolator().replace(s); } }
`
  );

  writeMavenRepo(
    consumerRepo,
    `<?xml version="1.0" encoding="UTF-8"?>
<project>
  <parent>
    <groupId>com.hkbank.platform</groupId>
    <artifactId>hkbank-spring-boot-parent</artifactId>
    <version>2.4.1</version>
    <relativePath/>
  </parent>
  <groupId>com.hkbank.payments</groupId>
  <artifactId>hk-remittance-service</artifactId>
  <version>1.0.0</version>
  <properties>
    <java.version>17</java.version>
  </properties>
</project>`,
    `package com.hkbank.app;
import org.apache.commons.text.StringSubstitutor;
public class App { public String fmt(String s) { return StringSubstitutor.createInterpolator().replace(s); } }
`
  );

  const csvPath = path.join(base, 'intake.csv');
  fs.writeFileSync(
    csvPath,
    [
      'repo_url,cve_id,package_key,installed_version,fixed_version,severity',
      'https://github.hkbank.internal/platform/hkbank-spring-boot-parent,CVE-2022-42889,org.apache.commons:commons-text,1.9,1.12.0,CRITICAL',
      'https://github.hkbank.internal/payments/hk-remittance-service,CVE-2025-CORP-01,com.hkbank.platform:hkbank-spring-boot-parent,2.4.1,,CRITICAL',
      'https://github.hkbank.internal/payments/hk-remittance-service,CVE-2022-42889,org.apache.commons:commons-text,1.9,1.12.0,CRITICAL'
    ].join('\n') + '\n',
    'utf8'
  );

  const res = await runParallelPortfolio({
    csvPath,
    repoMap: {
      'https://github.hkbank.internal/platform/hkbank-spring-boot-parent': parentRepo,
      'https://github.hkbank.internal/payments/hk-remittance-service': consumerRepo
    },
    outDir,
    workRoot: path.join(outDir, 'workspaces'),
    concurrency: 4,
    referenceDate: '2026-12-15',
    runId: 'adaptive-wave-upgrade',
    skipBuildExec: true
  });

  // Verify 2-wave DAG execution plan
  assert.equal(res.executionPlan.strategy, 'ADAPTIVE_DAG_WAVES');
  assert.equal(res.executionPlan.totalWaves, 2);
  assert.deepEqual(res.executionPlan.waveTelemetry[0].apps, ['hkbank-spring-boot-parent']);
  assert.deepEqual(res.executionPlan.waveTelemetry[1].apps, ['hk-remittance-service']);

  const parentApp = res.metrics.apps.find((a) => a.appName === 'hkbank-spring-boot-parent');
  const consumerApp = res.metrics.apps.find((a) => a.appName === 'hk-remittance-service');
  assert.equal(parentApp.waveIndex, 0);
  assert.equal(consumerApp.waveIndex, 1);

  // Consumer dynamically adopted Wave 0's planned 2.4.2 release AND subsumed CVE-2022-42889 without redundant pins!
  const consumerPom = fs.readFileSync(path.join(consumerApp.repoDir, 'pom.xml'), 'utf8');
  assert.match(consumerPom, /<parent>[\s\S]*?<version>2\.4\.2<\/version>[\s\S]*?<\/parent>/);
  assert.ok(!consumerPom.includes('<dependencyManagement>'), 'Child CVE must be subsumed with 0 redundant pins');
  assert.equal(consumerApp.bomSummary.subsumedCves.length, 1);
  assert.equal(consumerApp.bomSummary.upstreamDependencies.length, 1);
  assert.equal(consumerApp.bomSummary.upstreamDependencies[0].status, 'UPGRADED_PR_DEPENDENCY');
  assert.equal(consumerApp.cves.every((c) => c.cleared), true);

  // Reports pass strict GFM validation and document wave DAG + upstream PR merge order
  const execMd = fs.readFileSync(res.outputs.executiveSummaryPath, 'utf8');
  assert.equal(validateMarkdownFormat(execMd).valid, true);
  assert.match(execMd, /Adaptive DAG Wave Execution Plan/);
  assert.match(execMd, /MAVEN_PARENT_POM/);

  const consumerReview = fs.readFileSync(consumerApp.reviewReportPath, 'utf8');
  assert.equal(validateMarkdownFormat(consumerReview).valid, true);
  assert.match(consumerReview, /Upstream PR \/ Release Merge Order/);
  assert.match(consumerReview, /2\.4\.2/);

  // CLI `portfolio-plan` smoke test against the exact same CSV & repo-map
  const repoMapFile = path.join(base, 'repo-map.json');
  fs.writeFileSync(
    repoMapFile,
    JSON.stringify({
      'https://github.hkbank.internal/platform/hkbank-spring-boot-parent': parentRepo,
      'https://github.hkbank.internal/payments/hk-remittance-service': consumerRepo
    }),
    'utf8'
  );
  const cliOut = execFileSync(
    process.execPath,
    [path.resolve('harness/cli.mjs'), 'portfolio-plan', '--csv', csvPath, '--repo-map', repoMapFile],
    { encoding: 'utf8' }
  );
  const planJson = JSON.parse(cliOut);
  assert.equal(planJson.strategy, 'ADAPTIVE_DAG_WAVES');
  assert.equal(planJson.totalWaves, 2);
});

test('E2E Cross-Wave Propagation (Blocked Major Path): Wave 0 parent blocked on Track D triggers tactical cohesive override & compat guard in Wave 1 consumer', async () => {
  const base = makeTmpDir('foss-wave-blocked-e2e-');
  const parentRepo = path.join(base, 'hkbank-legacy-parent');
  const consumerRepo = path.join(base, 'hk-legacy-app');
  const outDir = path.join(base, 'out');

  writeMavenRepo(
    parentRepo,
    `<?xml version="1.0" encoding="UTF-8"?>
<project>
  <parent>
    <groupId>org.springframework.boot</groupId>
    <artifactId>spring-boot-starter-parent</artifactId>
    <version>2.7.18</version>
    <relativePath/>
  </parent>
  <groupId>com.hkbank.platform</groupId>
  <artifactId>hkbank-legacy-parent</artifactId>
  <version>2.7.1</version>
  <packaging>pom</packaging>
  <properties><java.version>11</java.version></properties>
</project>`
  );

  writeMavenRepo(
    consumerRepo,
    `<?xml version="1.0" encoding="UTF-8"?>
<project>
  <parent>
    <groupId>com.hkbank.platform</groupId>
    <artifactId>hkbank-legacy-parent</artifactId>
    <version>2.7.1</version>
    <relativePath/>
  </parent>
  <groupId>com.hkbank.legacy</groupId>
  <artifactId>hk-legacy-app</artifactId>
  <version>1.0.0</version>
  <properties><java.version>11</java.version></properties>
  <dependencies>
    <dependency>
      <groupId>org.springframework.boot</groupId>
      <artifactId>spring-boot-starter-web</artifactId>
      <version>2.7.18</version>
    </dependency>
  </dependencies>
</project>`,
    `package com.hkbank.app;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.web.client.RestTemplate;
public class App { ObjectMapper m = new ObjectMapper(); RestTemplate rt = new RestTemplate(); }
`
  );

  const csvPath = path.join(base, 'intake.csv');
  fs.writeFileSync(
    csvPath,
    [
      'repo_url,cve_id,package_key,installed_version,fixed_version,severity',
      'https://github.hkbank.internal/platform/hkbank-legacy-parent,CVE-2025-BOOT-27,org.springframework.boot:spring-boot-starter-parent,2.7.18,3.5.6,CRITICAL',
      'https://github.hkbank.internal/legacy/hk-legacy-app,CVE-2025-SW-6,org.springframework:spring-web,5.3.31,6.1.6,CRITICAL',
      'https://github.hkbank.internal/legacy/hk-legacy-app,CVE-2025-JACKSON-2,com.fasterxml.jackson.core:jackson-databind,2.13.5,2.15.4,HIGH'
    ].join('\n') + '\n',
    'utf8'
  );

  const res = await runParallelPortfolio({
    csvPath,
    repoMap: {
      'https://github.hkbank.internal/platform/hkbank-legacy-parent': parentRepo,
      'https://github.hkbank.internal/legacy/hk-legacy-app': consumerRepo
    },
    outDir,
    workRoot: path.join(outDir, 'workspaces'),
    concurrency: 4,
    referenceDate: '2026-12-15',
    runId: 'adaptive-wave-blocked',
    skipBuildExec: true
  });

  const consumerApp = res.metrics.apps.find((a) => a.appName === 'hk-legacy-app');
  assert.equal(consumerApp.waveIndex, 1);
  assert.equal(consumerApp.bomSummary.upstreamDependencies[0].status, 'BLOCKED_MAJOR');

  // Unsafe Spring 6 pin blocked, cohesive Jackson property applied with temporary comment, parent stays 2.7.1
  const springCve = consumerApp.cves.find((c) => c.cveId === 'CVE-2025-SW-6');
  const jacksonCve = consumerApp.cves.find((c) => c.cveId === 'CVE-2025-JACKSON-2');
  assert.equal(springCve.compatibilityBlocked, true);
  assert.equal(jacksonCve.cleared, true);

  const consumerPom = fs.readFileSync(path.join(consumerApp.repoDir, 'pom.xml'), 'utf8');
  assert.match(consumerPom, /<parent>[\s\S]*?<version>2\.7\.1<\/version>[\s\S]*?<\/parent>/);
  // Principle #4 fail-closed unresolved corporate parent -> Rank-1 child <dependencyManagement> cohesive jackson-bom import!
  assert.match(consumerPom, /<artifactId>jackson-bom<\/artifactId>[\s\S]*?<version>2\.15\.4<\/version>/);
  assert.ok(!consumerPom.includes('6.1.6'));
});

test('computeAdaptiveConcurrencyFromHeadroom maximizes concurrency eagerly with 10% default reserve (90% utilization) and scales down live under memory pressure', () => {
  // High-spec workstation (16 cores, 64 GB total, 48 GB free) -> eager 10% reserve & 64 ceiling
  const highStatic = computeAdaptiveConcurrencyFromHeadroom({
    verifyBuild: false,
    hasJvmRepos: false,
    requestedConcurrency: 'auto',
    systemProbe: () => ({ cpuCount: 16, totalMemMb: 65536, freeMemMb: 49152, loadAvg1m: 1.0 })
  });
  assert.equal(highStatic.mode, 'AUTO_HEADROOM');
  assert.equal(highStatic.reserveRatio, 0.1);
  assert.equal(highStatic.reserveMemMb, Math.round(65536 * 0.1));
  assert.equal(highStatic.hardCeiling, 64);
  assert.equal(highStatic.computedConcurrency, 30);

  const highJvmBuild = computeAdaptiveConcurrencyFromHeadroom({
    verifyBuild: true,
    hasJvmRepos: true,
    requestedConcurrency: 'auto',
    systemProbe: () => ({ cpuCount: 16, totalMemMb: 65536, freeMemMb: 49152, loadAvg1m: 1.0 })
  });
  assert.equal(highJvmBuild.perWorkerMb, 1536);
  assert.equal(highJvmBuild.computedConcurrency, 15);

  // 24-core CI runner with 64 GB RAM -> uses 22 eager build slots (~90% CPU) instead of old 16 cap
  const runner24 = computeAdaptiveConcurrencyFromHeadroom({
    verifyBuild: true,
    hasJvmRepos: false,
    requestedConcurrency: 'auto',
    systemProbe: () => ({ cpuCount: 24, totalMemMb: 65536, freeMemMb: 49152, loadAvg1m: 0 })
  });
  assert.equal(runner24.reserveCores, 2);
  assert.equal(runner24.computedConcurrency, 22);

  // Constrained VM (8 cores, 8 GB total, 2.8 GB free) -> memory-bounded for JVM builds to prevent OOM
  const tightJvm = computeAdaptiveConcurrencyFromHeadroom({
    verifyBuild: true,
    hasJvmRepos: true,
    requestedConcurrency: 'auto',
    systemProbe: () => ({ cpuCount: 8, totalMemMb: 8192, freeMemMb: 2800, loadAvg1m: 0 })
  });
  assert.equal(tightJvm.reserveMemMb, Math.round(8192 * 0.1));
  assert.equal(tightJvm.computedConcurrency, 1);

  // Live mid-wave headroom pressure triggers HEADROOM_THROTTLE_DOWN immediately
  let simulatedFreeMb = 32768;
  const controller = new AdaptiveConcurrencyController({
    maxConcurrency: 'auto',
    verifyBuild: true,
    hasJvmRepos: true,
    systemProbe: () => ({ cpuCount: 8, totalMemMb: 32768, freeMemMb: simulatedFreeMb, loadAvg1m: 0 })
  });
  assert.equal(controller.currentLimit, 7);

  simulatedFreeMb = 5000; // Drops so only 1 JVM worker fits above 10% reserve (~3277 MB)
  controller.refreshFromHeadroom();
  assert.equal(controller.currentLimit, 1);
  assert.equal(controller.getSummary().headroomThrottleCount, 1);
});

test('acquireRepo defaults to main branch for checkout and isolated worktree even if source repo has another branch checked out', () => {
  const base = makeTmpDir('foss-main-default-');
  const srcRepo = path.join(base, 'src-repo');
  const workRoot = path.join(base, 'work');
  fs.mkdirSync(srcRepo, { recursive: true });
  fs.writeFileSync(path.join(srcRepo, 'README.md'), 'main-content\n', 'utf8');

  // Initialize a real local git repo with `main` and switch HEAD to a separate `feature/wip` branch
  execFileSync('git', ['init', '-b', 'main'], { cwd: srcRepo, stdio: 'pipe' });
  execFileSync('git', ['config', 'user.name', 'Test'], { cwd: srcRepo, stdio: 'pipe' });
  execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: srcRepo, stdio: 'pipe' });
  execFileSync('git', ['add', '.'], { cwd: srcRepo, stdio: 'pipe' });
  execFileSync('git', ['commit', '-m', 'init main'], { cwd: srcRepo, stdio: 'pipe' });
  execFileSync('git', ['checkout', '-b', 'feature/wip'], { cwd: srcRepo, stdio: 'pipe' });
  fs.writeFileSync(path.join(srcRepo, 'README.md'), 'feature-wip-content\n', 'utf8');
  execFileSync('git', ['add', '.'], { cwd: srcRepo, stdio: 'pipe' });
  execFileSync('git', ['commit', '-m', 'wip commit'], { cwd: srcRepo, stdio: 'pipe' });

  // Acquire with useWorktree: true — must check out from `main` by default, NOT `feature/wip`!
  const acquired = acquireRepo('https://git/src-repo', {
    workRoot,
    repoMap: { 'https://git/src-repo': srcRepo },
    runId: 'main-check',
    useWorktree: true
  });
  assert.equal(acquired.baseBranch, 'main');
  assert.equal(acquired.sourceMode, 'git-worktree');
  assert.equal(fs.readFileSync(path.join(acquired.repoDir, 'README.md'), 'utf8').trim(), 'main-content');

  // Clean up worktree
  try {
    execFileSync('git', ['worktree', 'remove', '--force', acquired.repoDir], { cwd: srcRepo, stdio: 'pipe' });
  } catch {
    // Ignore cleanup errors on temp dir
  }
});
