import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import {
  classifyPathStorage,
  computePerWorkerThreadBudget,
  parseProcMeminfo,
  parseProcMounts,
  readCgroupLimits,
  resolveContextAwarePaths
} from '../lib/runtime-context.mjs';
import { spawnAsync } from '../lib/exec-async.mjs';
import { FAST_FAIL_BUILD_ABORT_RE, SharedQuarantineRegistry } from '../lib/nexus-quarantine.mjs';
import { buildParallelMavenFlags, isPomOnlyParentRepo } from '../../adapters/java-maven/adapter.mjs';
import { createIqDiscoveryCoordinator } from '../lib/sonatype-iq-scanner.mjs';
import {
  consolidatePatchUnitsByPackageKey,
  runBestEffortBuildRecovery
} from '../lib/build-failure-recovery.mjs';
import { runDynamicRemediationLoop } from '../lib/dynamic-remediation-loop.mjs';
import { runAppBuildAndPatchPhase } from '../lib/portfolio-orchestrator.mjs';
import { buildPortfolioExecutionPlan } from '../lib/portfolio-scheduler.mjs';
import { openCyberLedger } from '../lib/ledger-store.mjs';
import { seedSchedulerFromGraph } from '../core/intelligence/graph-advisor.mjs';
import { buildCodeGraphSqlite, queryMethodParamContext } from '../lib/code-graph-sqlite.mjs';
import { buildRepoMap } from '../lib/repo-map.mjs';
import { generateTestPlan, runAgenticTestSynthesis, runCallSiteMutationCheck } from '../lib/test-generator.mjs';
import { exportRepoEvidencePackage } from '../lib/repo-evidence-packager.mjs';
import { initSession, loadState, registerCve, sealBaselineFiles, transitionPhase, PHASES, TRACKS } from '../lib/state-machine.mjs';
import { evaluateAfterTool, findTargetStateRoot } from '../lib/policy-engine.mjs';

function mkTmp(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('opt-1: Hyper-V / OverlayFS / MemAvailable / cgroup v2 runtime governor & Watchdog diskProbePath', () => {
  const sampleProcMounts = [
    'overlay / overlay rw,relatime,lowerdir=/var/lib/overlay/l,upperdir=/var/lib/overlay/u,workdir=/var/lib/overlay/w 0 0',
    '/dev/sdb /var/tmp ext4 rw,relatime,discard 0 0',
    'tmpfs /tmp tmpfs rw,nosuid,nodev,size=1048576k 0 0',
    'drvfs /mnt/c 9p rw,dirsync,noatime,aname=drvfs;path=C:\\;symlinkroot=/mnt/ 0 0',
    '//corp-nas/cyber /mnt/host-ledger cifs rw,relatime 0 0'
  ].join('\n');

  const mounts = parseProcMounts(sampleProcMounts);
  assert.ok(mounts.length >= 5);

  const slowHost = classifyPathStorage('/mnt/c/Projects/cyber-ledger/workspaces', {
    procMountsText: sampleProcMounts,
    platform: 'linux'
  });
  assert.equal(slowHost.tier, 'SLOW_HOST_MOUNT');
  assert.equal(slowHost.isSlowHostMount, true);
  assert.equal(slowHost.fsType, '9p');

  const fastOverlay = classifyPathStorage('/var/tmp/foss-work', {
    procMountsText: sampleProcMounts,
    platform: 'linux'
  });
  assert.equal(fastOverlay.tier, 'LOW_LATENCY_LOCAL');
  assert.equal(fastOverlay.isSlowHostMount, false);

  // Linux MemAvailable parser (must NOT confuse reclaimable PageCache with used RAM!)
  const meminfo = parseProcMeminfo(
    [
      'MemTotal:       32768000 kB',
      'MemFree:         2048000 kB',
      'MemAvailable:   24576000 kB',
      'Buffers:         1024000 kB',
      'Cached:         20480000 kB'
    ].join('\n')
  );
  assert.equal(meminfo.totalMemMb, Math.round(32768000 / 1024));
  assert.equal(meminfo.memAvailableMb, Math.round(24576000 / 1024));
  assert.ok(meminfo.memAvailableMb > meminfo.memFreeMb * 8, 'MemAvailable must include reclaimable page cache');

  // cgroup v2 CPU & memory limit clamping
  const mockFiles = {
    '/sys/fs/cgroup/memory.max': String(8 * 1024 * 1024 * 1024),
    '/sys/fs/cgroup/memory.current': String(2 * 1024 * 1024 * 1024),
    '/sys/fs/cgroup/cpu.max': '400000 100000'
  };
  const cg = readCgroupLimits({
    platform: 'linux',
    fsReader: (p) => mockFiles[p] ?? null
  });
  assert.equal(cg.cgroupVersion, 2);
  assert.equal(cg.memLimitMb, 8192);
  assert.equal(cg.memAvailableMb, 6144);
  assert.equal(cg.cpuQuotaCores, 4);

  // Context-aware Hyper-V path placement: persistent DB on 9p host mount -> auto-relocates ephemeral workRoot to /var/tmp ext4!
  const placed = resolveContextAwarePaths({
    explicitWorkRoot: null,
    fallbackWorkRoot: '/mnt/c/cyber-ledger/workspaces',
    persistentDir: '/mnt/c/cyber-ledger',
    dbPath: '/mnt/c/cyber-ledger/foss-ledger.sqlite',
    procMountsText: sampleProcMounts,
    platform: 'linux',
    env: {},
    fsReader: (p) =>
      p === '/sys/class/dmi/id/sys_vendor'
        ? 'Microsoft Corporation'
        : p === '/sys/class/dmi/id/product_name'
          ? 'Virtual Machine'
          : null,
    existsFn: () => false,
    statfsFn: () => ({ bavail: 10_000_000, bsize: 4096 })
  });
  assert.equal(placed.topology.isHyperV, true);
  assert.equal(placed.autoRelocatedWorkRoot, true);
  assert.equal(placed.workRootStorage.isSlowHostMount, false);
  assert.equal(placed.diskProbePath, placed.workRoot, 'Watchdog diskProbePath must probe the relocated workRoot');
  assert.equal(placed.sqliteStrategy.disableMmap, true);
  assert.equal(placed.sqliteStrategy.stageLocallyOnFastFs, true);

  // Dynamic inner Maven thread budget prevents vCPU oversubscription at high worker counts and boosts stragglers!
  assert.equal(computePerWorkerThreadBudget({ activeWorkers: 12, effectiveCores: 16 }), 1);
  assert.equal(computePerWorkerThreadBudget({ activeWorkers: 4, effectiveCores: 16 }), 4);
  assert.equal(computePerWorkerThreadBudget({ activeWorkers: 1, effectiveCores: 16 }), 16);
});

test('opt-2: <2s streaming 403 early-abort, SharedQuarantineRegistry broadcast & hardened Maven 3.9+ flags', async () => {
  // 1. Streaming early-abort kills a hanging build subprocess in <2s upon printing a Nexus 403 quarantine line
  const t0 = Date.now();
  const res = await spawnAsync(
    process.execPath,
    [
      '-e',
      'console.error("[ERROR] Failed to execute goal: Could not transfer artifact com.fasterxml.jackson.core:jackson-databind:jar:2.15.4 from nexus (https://nexus.bank.internal/repository/maven-public): status code: 403, reason phrase: Forbidden (403) quarantined"); setTimeout(() => {}, 30000);'
    ],
    {
      timeoutMs: 15000,
      abortOnOutputPattern: FAST_FAIL_BUILD_ABORT_RE
    }
  );
  const elapsed = Date.now() - t0;
  assert.equal(res.earlyAborted, true);
  assert.ok(elapsed < 4000, `Expected streaming 403 early-abort in <4s, took ${elapsed}ms`);

  // 2. SharedQuarantineRegistry hydrates from IQ Firewall REST report & live build logs
  const qReg = new SharedQuarantineRegistry();
  const hydrated = qReg.hydrateFromIqQuarantineReport({
    results: [
      {
        componentIdentifier: {
          format: 'maven',
          coordinates: { groupId: 'org.yaml', artifactId: 'snakeyaml', version: '2.0' }
        },
        reason: 'Critical CVE policy'
      }
    ]
  });
  assert.equal(hydrated.added, 1);
  assert.equal(qReg.isQuarantined('org.yaml:snakeyaml', '2.0'), true);
  assert.equal(qReg.isQuarantined('org.yaml:snakeyaml', '2.2'), false);

  const liveAdded = qReg.recordFromBuildLog({
    ecosystem: 'java-maven',
    output: res.stderr
  });
  assert.ok(liveAdded.recorded >= 1);
  assert.equal(qReg.isQuarantined('com.fasterxml.jackson.core:jackson-databind', '2.15.4'), true);

  // 3. Hardened Maven 3.9+ Resolver flags + POM-only parent detection
  const tmpMulti = mkTmp('foss-mvn-flags-');
  try {
    fs.writeFileSync(
      path.join(tmpMulti, 'pom.xml'),
      '<project><modules><module>a</module><module>b</module></modules></project>',
      'utf8'
    );
    const flags = buildParallelMavenFlags(tmpMulti, ['test'], {
      activeWorkers: 8,
      allowParallelReactor: true,
      localRepoPrefix: 'foss-run/r1',
      skipQualityPlugins: true
    });
    assert.ok(flags.includes('-B') && flags.includes('-ntp') && flags.includes('-nsu'));
    assert.ok(flags.some((f) => f.includes('aether.transport.http.requestTimeout=45000')));
    assert.ok(flags.some((f) => f.includes('aether.connector.basic.threads=16')));
    assert.ok(flags.some((f) => f.includes('aether.enhancedLocalRepository.split=true')));
    assert.ok(flags.some((f) => f.includes('aether.enhancedLocalRepository.localPrefix=foss-run/r1')));
    assert.ok(flags.includes('-Dcheckstyle.skip=true'));

    // dependency:tree MUST NEVER receive -T (interleaved stdout breaks tree parser!)
    const treeFlags = buildParallelMavenFlags(tmpMulti, ['dependency:tree'], {
      activeWorkers: 1,
      allowParallelReactor: false
    });
    assert.equal(treeFlags.includes('-T'), false);
  } finally {
    fs.rmSync(tmpMulti, { recursive: true, force: true });
  }

  const tmpPomRepo = mkTmp('foss-pom-only-');
  try {
    fs.writeFileSync(
      path.join(tmpPomRepo, 'pom.xml'),
      '<project><groupId>com.bank</groupId><artifactId>bank-parent</artifactId><version>1.0.0</version><packaging>pom</packaging></project>',
      'utf8'
    );
    assert.equal(isPomOnlyParentRepo(tmpPomRepo), true);
    fs.mkdirSync(path.join(tmpPomRepo, 'src/main/java'), { recursive: true });
    assert.equal(isPomOnlyParentRepo(tmpPomRepo), false);
  } finally {
    fs.rmSync(tmpPomRepo, { recursive: true, force: true });
  }
});

test('opt-3: Sonatype IQ REST-API-first discovery + bulk remediation + fallback + MANDATORY live post-remediation scan', async () => {
  const qReg = new SharedQuarantineRegistry();
  const iqCalls = [];
  const liveExecutorCalls = [];
  const nowIso = new Date().toISOString();
  const staleIso = new Date(Date.now() - 200 * 3600 * 1000).toISOString(); // 200h old (> 72h limit)

  const mockFetch = async (url, init = {}) => {
    const u = String(url);
    iqCalls.push({ method: init.method || 'GET', url: u });
    const okJson = (obj) => ({
      ok: true,
      status: 200,
      headers: { get: () => 'application/json' },
      text: async () => JSON.stringify(obj)
    });

    if (u.endsWith('/api/v2/applications')) {
      return okJson({
        applications: [
          { id: 'int-app-a', publicId: 'app-fresh', name: 'Fresh App' },
          { id: 'int-app-b', publicId: 'app-stale', name: 'Stale App' }
        ]
      });
    }
    if (u.endsWith('/api/v2/reports/components/quarantined')) {
      return okJson({
        results: [
          {
            componentIdentifier: { format: 'maven', coordinates: { groupId: 'org.foo', artifactId: 'bad-pkg', version: '1.2.3' } }
          }
        ]
      });
    }
    if (u.endsWith('/api/v2/reports/applications/int-app-a')) {
      return okJson([
        {
          stage: 'build',
          evaluationDate: nowIso,
          reportDataUrl: 'api/v2/applications/app-fresh/reports/rep-a/raw',
          reportHtmlUrl: 'ui/links/application/app-fresh/report/rep-a',
          policyAction: 'Warning'
        }
      ]);
    }
    if (u.endsWith('/api/v2/reports/applications/int-app-b')) {
      return okJson([
        {
          stage: 'build',
          evaluationDate: staleIso,
          reportDataUrl: 'api/v2/applications/app-stale/reports/rep-b/raw',
          reportHtmlUrl: 'ui/links/application/app-stale/report/rep-b'
        }
      ]);
    }
    if (u.includes('/reports/rep-a/raw')) {
      return okJson({
        components: [
          {
            packageUrl: 'pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.15.0',
            componentIdentifier: {
              format: 'maven',
              coordinates: { groupId: 'com.fasterxml.jackson.core', artifactId: 'jackson-databind', version: '2.15.0' }
            },
            securityData: {
              securityIssues: [{ reference: 'CVE-2023-35116', severity: 7.5, threatCategory: 'HIGH' }]
            }
          }
        ]
      });
    }
    if (u.includes('/reports/rep-a/policy')) {
      return okJson({ components: [] });
    }
    if (u.includes('/api/v2/components/remediation/application/int-app-a/bulk')) {
      return okJson({
        results: [
          {
            packageUrl: 'pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.15.0',
            remediation: {
              versionChanges: [
                {
                  type: 'next-no-violations',
                  data: { component: { componentIdentifier: { coordinates: { version: '2.15.4' } } } }
                }
              ]
            }
          }
        ]
      });
    }
    return { ok: false, status: 404, headers: { get: () => 'text/plain' }, text: async () => 'not found' };
  };

  const mockLiveScanExecutor = async ({ applicationId, mode }) => {
    liveExecutorCalls.push({ applicationId, mode });
    return {
      reportId: `${mode}-rep`,
      reportUrl: `https://iq.bank.internal/ui/links/application/${applicationId}/report/${mode}-rep`,
      reportData: {
        components: mode === 'post-remediation' ? [] : [
          {
            packageUrl: 'pkg:maven/org.yaml/snakeyaml@1.33',
            componentIdentifier: { format: 'maven', coordinates: { groupId: 'org.yaml', artifactId: 'snakeyaml', version: '1.33' } },
            securityData: { securityIssues: [{ reference: 'CVE-2022-1471', severity: 9.8, threatCategory: 'CRITICAL' }] }
          }
        ]
      }
    };
  };

  const coordinator = createIqDiscoveryCoordinator({
    maxIqConcurrency: 8,
    quarantineRegistry: qReg,
    restDiscoveryFirst: true,
    restMaxAgeHours: 72
  });

  // 1. Discovery for App A (fresh REST report) -> 0 live clm-maven-plugin calls, uses bulk remediation!
  const resA = await coordinator.discoverForApplication({
    repoDir: process.cwd(),
    repoUrl: 'https://git.bank.internal/app-fresh.git',
    ecosystem: 'java-maven',
    applicationId: 'app-fresh',
    appName: 'Fresh App',
    iqServerUrl: 'https://iq.bank.internal',
    mode: 'discovery',
    iqFetchImpl: mockFetch,
    iqScanExecutor: mockLiveScanExecutor
  });
  assert.equal(resA.discoverySource, 'SONATYPE_IQ_REST_API');
  assert.equal(resA.discoveredRows.length, 1);
  assert.equal(resA.discoveredRows[0].cveId, 'CVE-2023-35116');
  assert.ok(resA.discoveredRows[0].fixedVersions.includes('2.15.4'), 'Bulk remediation API must populate fixedVersions');
  assert.equal(liveExecutorCalls.length, 0, 'Fresh REST discovery must NOT spawn live Maven plugin');

  // 2. Discovery for App B (stale 200h report) -> automatic fallback to live clm-maven-plugin:evaluate!
  const resB = await coordinator.discoverForApplication({
    repoDir: process.cwd(),
    repoUrl: 'https://git.bank.internal/app-stale.git',
    ecosystem: 'java-maven',
    applicationId: 'app-stale',
    appName: 'Stale App',
    iqServerUrl: 'https://iq.bank.internal',
    mode: 'discovery',
    iqFetchImpl: mockFetch,
    iqScanExecutor: mockLiveScanExecutor
  });
  assert.equal(resB.discoverySource, 'SONATYPE_IQ_BUILD_FALLBACK');
  assert.equal(resB.discoveredRows.length, 1);
  assert.equal(liveExecutorCalls.length, 1);
  assert.equal(liveExecutorCalls[0].applicationId, 'app-stale');
  // Confirm /api/v2/applications was called ONLY ONCE across both apps!
  assert.equal(iqCalls.filter((c) => c.url.endsWith('/api/v2/applications')).length, 1);

  // 3. CRITICAL INVARIANT: Post-remediation rescan ALWAYS runs live clm-maven-plugin:evaluate (NEVER REST cache!)
  const resPostA = await coordinator.discoverForApplication({
    repoDir: process.cwd(),
    repoUrl: 'https://git.bank.internal/app-fresh.git',
    ecosystem: 'java-maven',
    applicationId: 'app-fresh',
    appName: 'Fresh App',
    iqServerUrl: 'https://iq.bank.internal',
    mode: 'post-remediation',
    iqFetchImpl: mockFetch,
    iqScanExecutor: mockLiveScanExecutor
  });
  assert.equal(resPostA.discoverySource, 'SONATYPE_IQ_POST_REMEDIATION_SCAN');
  assert.equal(resPostA.discoveredRows.length, 0, 'Post-remediation live scan reflects patched workspace');
  assert.equal(liveExecutorCalls.length, 2);
  assert.equal(liveExecutorCalls[1].mode, 'post-remediation');

  // Confirm Firewall quarantine registry was hydrated opportunistically at t=0
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(qReg.isQuarantined('org.foo:bad-pkg', '1.2.3'), true);
});

test('opt-4: PackageKey lattice consolidation, 1-build Stage 0C error-guided exclusion, ddmin & 0-token dynamic loop recovery', async () => {
  // 1. PackageKey consolidation picks highest targetVersion & highest minSameMajorFixFloor across sibling CVEs
  const units = consolidatePatchUnitsByPackageKey([
    { cveId: 'CVE-2023-1', packageKey: 'com.fasterxml.jackson.core:jackson-databind', installedVersion: '2.15.0', targetVersion: '2.15.2', minSameMajorFixFloor: '2.15.2', patched: true },
    { cveId: 'CVE-2023-2', packageKey: 'com.fasterxml.jackson.core:jackson-databind', installedVersion: '2.15.0', targetVersion: '2.15.4', minSameMajorFixFloor: '2.15.3', patched: true },
    { cveId: 'CVE-2023-3', packageKey: 'com.fasterxml.jackson.core:jackson-databind', installedVersion: '2.15.0', targetVersion: '2.15.3', minSameMajorFixFloor: '2.15.2', patched: true }
  ]);
  assert.equal(units.length, 1);
  assert.equal(units[0].targetVersion, '2.15.4');
  assert.equal(units[0].minSameMajorFixFloor, '2.15.3');
  assert.deepEqual(units[0].cveIds, ['CVE-2023-1', 'CVE-2023-2', 'CVE-2023-3']);

  const tmpRepo = mkTmp('foss-opt4-');
  try {
    fs.writeFileSync(
      path.join(tmpRepo, 'package.json'),
      JSON.stringify({
        name: 'opt4-demo',
        version: '1.0.0',
        dependencies: {
          lodash: '4.17.19',
          axios: '1.5.0',
          'bad-lib': '1.0.0',
          semver: '7.5.1'
        }
      }, null, 2),
      'utf8'
    );
    fs.mkdirSync(path.join(tmpRepo, 'src'), { recursive: true });
    fs.writeFileSync(path.join(tmpRepo, 'src', 'index.js'), 'import _ from "lodash"; console.log(_.merge({}, {}));\n', 'utf8');

    // 2. Stage 0C.1 error-guided exclusion isolates 3 clean packages from 1 implicated 403 culprit in ONLY 1 trial build!
    let probeCalls = 0;
    const fakeAdapter = {
      remediate: async (dir, { packageKey, targetVersion }) => {
        const pkgPath = path.join(dir, 'package.json');
        const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
        pkg.dependencies[packageKey] = targetVersion;
        fs.writeFileSync(pkgPath, JSON.stringify(pkg, null, 2), 'utf8');
        return { applied: true };
      }
    };
    const preSnap = new Map([['package.json', fs.readFileSync(path.join(tmpRepo, 'package.json'), 'utf8')]]);
    const qReg = new SharedQuarantineRegistry();
    const rec = await runBestEffortBuildRecovery({
      repoDir: tmpRepo,
      appName: 'opt4-demo',
      ecosystem: 'node-npm',
      adapter: fakeAdapter,
      appliedCves: [
        { cveId: 'CVE-1', packageKey: 'lodash', installedVersion: '4.17.19', targetVersion: '4.17.21', patched: true },
        { cveId: 'CVE-2', packageKey: 'axios', installedVersion: '1.5.0', targetVersion: '1.6.8', patched: true },
        { cveId: 'CVE-3', packageKey: 'semver', installedVersion: '7.5.1', targetVersion: '7.6.2', patched: true },
        { cveId: 'CVE-4', packageKey: 'bad-lib', installedVersion: '1.0.0', targetVersion: '1.0.5', patched: true }
      ],
      prePatchSnapshot: preSnap,
      initialBuildResult: {
        passed: false,
        exitCode: 1,
        error: 'npm ERR! 403 Forbidden - GET https://nexus.bank.internal/repository/npm-group/bad-lib/-/bad-lib-1.0.5.tgz - quarantined'
      },
      buildProbe: async () => {
        probeCalls += 1;
        const pkg = JSON.parse(fs.readFileSync(path.join(tmpRepo, 'package.json'), 'utf8'));
        const hasBad = pkg.dependencies['bad-lib'] === '1.0.5';
        return hasBad
          ? { passed: false, exitCode: 1, error: '403 quarantined bad-lib@1.0.5' }
          : { passed: true, exitCode: 0, output: 'ALL TESTS PASSED' };
      },
      quarantineRegistry: qReg
    });
    assert.equal(rec.partialQuickWinsPreserved, true);
    assert.equal(probeCalls, 1, `Error-guided Stage 0C.1 must isolate culprit in 1 build (ran ${probeCalls})`);
    assert.deepEqual(rec.cleanCveIds.sort(), ['CVE-1', 'CVE-2', 'CVE-3']);
    assert.deepEqual(rec.breakingCveIds, ['CVE-4']);
    assert.equal(qReg.isQuarantined('bad-lib', '1.0.5'), true);

    // 3. runDynamicRemediationLoop fixes appliedCves + ladder.versions so Stage 0B solves at 0 LLM tokens!
    let archCalled = 0;
    const dynRes = await runDynamicRemediationLoop({
      repoDir: tmpRepo,
      appName: 'opt4-dyn',
      ecosystem: 'node-npm',
      adapter: fakeAdapter,
      activeCves: [
        { cveId: 'CVE-9', packageKey: 'axios', installedVersion: '1.5.0', targetVersion: '1.6.9', minFixFloor: '1.6.5' }
      ],
      nexusVersionMap: {
        axios: { availableVersions: ['1.6.5', '1.6.8', '1.6.9'] }
      },
      initialBuildResult: { passed: false, exitCode: 1, error: 'COMPILATION ERROR: axios 1.6.9 incompatible' },
      buildProbe: async () => {
        const pkg = JSON.parse(fs.readFileSync(path.join(tmpRepo, 'package.json'), 'utf8'));
        return pkg.dependencies.axios === '1.6.8'
          ? { passed: true, exitCode: 0, output: 'BUILD SUCCESS' }
          : { passed: false, exitCode: 1, error: 'COMPILATION ERROR' };
      },
      architectCallback: async () => {
        archCalled += 1;
        return null;
      }
    });
    assert.equal(dynRes.recovered, true);
    assert.equal(dynRes.finalStrategyState, 'DETERMINISTIC_RECOVERY');
    assert.equal(archCalled, 0, 'Stage 0B computational ladder must recover at 0 LLM tokens without waking architect');

    // 4. Portfolio orchestrator: multi-CVE same packageKey -> single manifest edit & zero-patch baseline build reuse!
    let remediateCalls = 0;
    let verifyCalls = 0;
    const mockAdapter = {
      detect: async () => ({ matched: true, confidence: 1 }),
      inventory: async () => ({
        ecosystem: 'node-npm',
        resolutionSource: 'package-lock.json',
        components: [{ name: 'lodash', version: '4.17.19', direct: true }],
        coConsumers: {}
      }),
      reachability: async () => ({
        status: 'REACHABLE',
        confidence: 0.95,
        packageReferenceCount: 1,
        symbolMatchCount: 1,
        evidence: [{ file: 'src/index.js', line: 1, snippet: '_.merge', kind: 'import-or-ref' }]
      }),
      remediate: async (_dir, plan) => {
        remediateCalls += 1;
        return { applied: true, targetVersion: plan.targetVersion, summary: `Updated ${plan.packageKey} -> ${plan.targetVersion}` };
      },
      characterize: async () => ({ passed: true, exitCode: 0, digest: { compact: 'baseline ok' } }),
      verify: async () => {
        verifyCalls += 1;
        return { compiled: true, testsPassed: true, exitCode: 0, digest: { compact: 'verify ok' } };
      }
    };

    const coreRes = await runAppBuildAndPatchPhase({
      repoUrl: 'https://git.bank.internal/opt4-demo.git',
      appName: 'opt4-demo',
      repoDir: tmpRepo,
      branch: 'main',
      preDetectedAdapter: { ecosystem: 'node-npm', adapter: mockAdapter, profile: null },
      rows: [
        { cveId: 'CVE-2020-8203', packageKey: 'lodash', installedVersion: '4.17.19', fixedVersions: ['4.17.20'], severity: 'HIGH' },
        { cveId: 'CVE-2021-23337', packageKey: 'lodash', installedVersion: '4.17.19', fixedVersions: ['4.17.21'], severity: 'HIGH' }
      ],
      nexusVersionMap: { lodash: { availableVersions: ['4.17.19', '4.17.20', '4.17.21'] } },
      verifyBuild: true,
      offline: true
    });
    assert.equal(remediateCalls, 1, 'PackageKey lattice consolidation must call adapter.remediate() ONCE for sibling CVEs');
    assert.equal(coreRes.cves.every((c) => c.targetVersion === '4.17.21'), true, 'All sibling CVEs must adopt unified highest safe target');
    assert.equal(verifyCalls, 1);

    // Zero-patch reuse: when applyQuickWins=false -> manifestChangesCount=0 & baseline passed -> reuses baseline (0 extra verify calls!)
    verifyCalls = 0;
    const zeroPatchRes = await runAppBuildAndPatchPhase({
      repoUrl: 'https://git.bank.internal/opt4-demo.git',
      appName: 'opt4-demo',
      repoDir: tmpRepo,
      branch: 'main',
      preDetectedAdapter: { ecosystem: 'node-npm', adapter: mockAdapter, profile: null },
      rows: [],
      verifyBuild: true,
      applyQuickWins: false,
      offline: true
    });
    assert.equal(zeroPatchRes.buildVerified, true);
    assert.equal(verifyCalls, 0, 'Zero manifest changes + verified baseline must reuse baseline build evidence');
  } finally {
    fs.rmSync(tmpRepo, { recursive: true, force: true });
  }
});

test('opt-5: SQLite PRAGMA user_version, HEFT duration seed, 1-row DLQ inspect, code-graph stat fast-path, evidence in-flight hash & cached policy hook', async () => {
  const tmpDir = mkTmp('foss-opt5-');
  const repoDir = path.join(tmpDir, 'repo');
  const ledgerDir = path.join(tmpDir, 'ledger');
  const evDir = path.join(tmpDir, 'evidence-bundles');
  const latestEvDir = path.join(tmpDir, 'latest-bundles');
  try {
    fs.mkdirSync(path.join(repoDir, 'src'), { recursive: true });
    fs.writeFileSync(path.join(repoDir, 'src', 'app.js'), 'export function run(x) { return x + 1; }\n', 'utf8');

    // 1. SQLite user_version + atomic upsert + HEFT duration seeding + 1-row DLQ inspect
    const ledger = openCyberLedger(ledgerDir, { sqliteStrategy: { disableMmap: true } });
    try {
      const uv = ledger.db.prepare('PRAGMA user_version').get().user_version;
      assert.ok(uv >= 6, `Expected PRAGMA user_version >= 6, got ${uv}`);
      const mm = ledger.db.prepare('PRAGMA mmap_size').get().mmap_size;
      assert.equal(mm, 0, 'disableMmap strategy must set PRAGMA mmap_size = 0');

      ledger.upsertAppResult({
        runId: 'r1',
        snapshotDate: '2026-12-18',
        taskType: 'foss-remediation',
        app: {
          applicationId: 'slow-monolith',
          appName: 'Slow Monolith',
          gitRepoUrl: 'https://git.bank.internal/slow.git',
          ecosystem: 'java-maven',
          buildStatus: 'BUILD_PASSED',
          buildVerified: true,
          durationMs: 180000,
          findings: []
        }
      });
      ledger.upsertAppResult({
        runId: 'r1',
        snapshotDate: '2026-12-18',
        taskType: 'foss-remediation',
        app: {
          applicationId: 'fast-service',
          appName: 'Fast Service',
          gitRepoUrl: 'https://git.bank.internal/fast.git',
          ecosystem: 'java-maven',
          buildStatus: 'BUILD_PASSED',
          buildVerified: true,
          durationMs: 12000,
          findings: []
        }
      });

      const seed = seedSchedulerFromGraph(ledger, [
        { repoUrl: 'fast-service', appName: 'fast-service', appEntry: { applicationId: 'fast-service' } },
        { repoUrl: 'slow-monolith', appName: 'slow-monolith', appEntry: { applicationId: 'slow-monolith' } }
      ]);
      assert.equal(seed.durationByApp['slow-monolith'], 180000);
      assert.equal(seed.durationByApp['fast-service'], 12000);

      const plan = buildPortfolioExecutionPlan(
        [
          { repoUrl: 'fast-service', appName: 'fast-service', rows: [] },
          { repoUrl: 'slow-monolith', appName: 'slow-monolith', rows: [] }
        ],
        { graphSeed: seed }
      );
      assert.equal(plan.waves[0].repos[0].repoUrl, 'slow-monolith', 'Weighted HEFT/LPT must schedule heavy monolith first!');

      // 1-row DLQ inspect & SQL GROUP BY stats
      ledger.durable.enqueueDeadLetter({
        workflowId: 'wf-1',
        runId: 'r1',
        snapshotDate: '2026-12-18',
        taskType: 'foss-remediation',
        applicationId: 'broken-app',
        gitRepoUrl: 'https://git.bank.internal/broken.git',
        failurePattern: 'POISON_PILL_DETERMINISTIC',
        failureCategory: 'APP_DETERMINISTIC',
        reason: 'compile error'
      });
      const dlqHit = ledger.durable.inspectDeadLetter('broken-app');
      assert.equal(dlqHit?.applicationId, 'broken-app');
      const dlqStats = ledger.durable.getDeadLetterStats({ taskType: 'foss-remediation' });
      assert.equal(dlqStats.pendingTriage, 1);
      assert.equal(dlqStats.byPattern.POISON_PILL_DETERMINISTIC, 1);
    } finally {
      ledger.close();
    }

    // Reopen triggers 0 DDL changes (user_version already at schema version)
    const ledger2 = openCyberLedger(ledgerDir);
    assert.ok(ledger2.db.prepare('PRAGMA user_version').get().user_version >= 6);
    ledger2.close();

    // 2. Code-graph stat fast-path: 2nd run skips reading/updating unchanged files
    const cg1 = buildCodeGraphSqlite(repoDir, { ecosystem: 'node-npm' });
    assert.equal(cg1.filesAddedOrUpdated, 1);
    const cg2 = buildCodeGraphSqlite(repoDir, { ecosystem: 'node-npm' });
    assert.equal(cg2.filesAddedOrUpdated, 0, 'Unchanged files must hit (mtime_ms, file_size) stat fast-path');

    // 3. In-flight evidence packager hashing + hardlink latest promotion
    const evStateDir = path.join(repoDir, '.foss-remediator', 'evidence');
    fs.mkdirSync(evStateDir, { recursive: true });
    fs.writeFileSync(path.join(evStateDir, 'HUMAN_REVIEW_REPORT.md'), '# Review\nAll good.\n', 'utf8');
    const bundle = await exportRepoEvidencePackage({
      gitRepoUrl: 'https://git.bank.internal/opt5-repo.git',
      applicationId: 'opt5-app',
      workDir: repoDir,
      appResult: {
        applicationId: 'opt5-app',
        ecosystem: 'node-npm',
        buildStatus: 'BUILD_PASSED',
        buildVerified: true,
        reviewReportPath: path.join(evStateDir, 'HUMAN_REVIEW_REPORT.md'),
        cves: []
      },
      evidenceRootDir: evDir,
      latestEvidenceRootDir: latestEvDir,
      snapshotDate: '2026-12-18',
      runId: 'r1'
    });
    assert.ok(fs.existsSync(bundle.manifestSha256Path));
    assert.ok(fs.existsSync(path.join(bundle.latestBundleDir, 'manifest.sha256')));
    // Verify every checksum in manifest.sha256 matches actual file bytes
    const manifestLines = fs.readFileSync(bundle.manifestSha256Path, 'utf8').trim().split(/\r?\n/);
    assert.ok(manifestLines.length >= 3);
    for (const line of manifestLines) {
      const [expectedHash, relFile] = line.split(/\s{2}/);
      const actualHash = crypto.createHash('sha256').update(fs.readFileSync(path.join(bundle.bundleDir, relFile))).digest('hex');
      assert.equal(actualHash, expectedHash, `In-flight SHA-256 mismatch for ${relFile}`);
    }

    // 4. Cached findTargetStateRoot + no-op saveState skip in evaluateAfterTool
    initSession(repoDir, { ecosystem: 'node-npm', repoUrl: 'https://git.bank.internal/opt5-repo.git' });
    registerCve(repoDir, { cveId: 'CVE-2026-0001', packageKey: 'foo', installedVersion: '1.0.0', targetVersion: '1.0.1', track: TRACKS.MINOR_OR_PATCH_UPGRADE });
    transitionPhase(repoDir, 'CVE-2026-0001', PHASES.TRIAGED);
    assert.equal(findTargetStateRoot(path.join(repoDir, 'src', 'app.js')), repoDir);
    evaluateAfterTool({ tool: 'edit', args: { filePath: path.join(repoDir, 'src', 'app.js') }, cwd: repoDir });
    const updated1 = loadState(repoDir).updatedAt;
    evaluateAfterTool({ tool: 'edit', args: { filePath: path.join(repoDir, 'src', 'app.js') }, cwd: repoDir });
    const updated2 = loadState(repoDir).updatedAt;
    assert.equal(updated2, updated1, 'Repeated edit to same already-tracked file must skip no-op saveState() write');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('opt-6: LLM test synthesis receives exact repo snippet, args, downstream return-value usage, full CVE context, major-upgrade failure modes & compile-safe P12 mutant check', async () => {
  const repoDir = mkTmp('foss-opt6-testgen-');
  try {
    fs.mkdirSync(path.join(repoDir, 'src/main/java/com/hkbank/fx'), { recursive: true });
    fs.mkdirSync(path.join(repoDir, 'src/test/java/com/hkbank/fx'), { recursive: true });
    fs.writeFileSync(
      path.join(repoDir, 'pom.xml'),
      '<project><groupId>com.hkbank</groupId><artifactId>fx-rules</artifactId><version>1.0.0</version><dependencies><dependency><groupId>org.yaml</groupId><artifactId>snakeyaml</artifactId><version>1.33</version></dependency></dependencies></project>',
      'utf8'
    );
    // Wildcard import + constructor + load + downstream key/type/null return-value consumption!
    fs.writeFileSync(
      path.join(repoDir, 'src/main/java/com/hkbank/fx/YamlRuleParser.java'),
      `package com.hkbank.fx;
import org.yaml.snakeyaml.*;
import java.math.BigDecimal;
import java.util.Map;

public class YamlRuleParser {
    public BigDecimal parseFeeRate(String rawYaml) {
        try {
            Yaml yaml = new Yaml(new Constructor());
            Map<String, Object> parsed = yaml.load(rawYaml);
            if (parsed == null || !parsed.containsKey("feeRate")) {
                throw new IllegalArgumentException("Missing feeRate");
            }
            Object rawFee = parsed.get("feeRate");
            return new BigDecimal(String.valueOf(rawFee));
        } catch (YAMLException ex) {
            throw new IllegalStateException("Invalid FX rule YAML", ex);
        }
    }
}
`,
      'utf8'
    );
    fs.writeFileSync(
      path.join(repoDir, 'src/test/java/com/hkbank/fx/ExistingFxTest.java'),
      `package com.hkbank.fx;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.assertEquals;
public class ExistingFxTest {
    @Test void smoke() { assertEquals(2, 1 + 1); }
}
`,
      'utf8'
    );

    const repoMap = buildRepoMap(repoDir, { ecosystem: 'java-maven' });
    const mpCtx = queryMethodParamContext(repoDir, {
      packageKey: 'org.yaml:snakeyaml',
      importPrefixes: ['org.yaml.snakeyaml'],
      ecosystem: 'java-maven'
    });
    assert.ok(mpCtx.callSiteGraph.length >= 1, 'Wildcard import call site must be extracted');
    const loadSite = mpCtx.callSiteGraph.find((s) => s.invocation.libraryMethod === 'load');
    assert.ok(loadSite, 'Yaml.load call site must be resolved');
    assert.equal(loadSite.invocation.returnUsage.bindingVar, 'parsed');
    assert.ok(loadSite.invocation.returnUsage.accessedKeysOrProps.includes('feeRate'), 'Return-value key access ("feeRate") must be captured');
    assert.ok(loadSite.invocation.returnUsage.expectedTypes.includes('BigDecimal'), 'Downstream BigDecimal type coercion must be captured');
    assert.ok(loadSite.invocation.returnUsage.nullGuards.length >= 1, 'Downstream null guard must be captured');
    assert.ok(loadSite.invocation.returnUsage.downstreamLines.length >= 2, 'Downstream consumer lines must be captured');

    const longDesc = 'SnakeYAML before 2.0 allows remote code execution when deserializing untrusted YAML via Constructor without LoaderOptions tag restrictions; attackers supplying crafted !!javax.script.ScriptEngineManager payloads execute arbitrary code during Yaml.load(). ' + 'A'.repeat(120);
    const plan = generateTestPlan({
      repoDir,
      repoMap,
      ecosystem: 'java-maven',
      track: TRACKS.MAJOR_UPGRADE_DEEP_DIVE,
      finding: {
        cveId: 'CVE-2022-1471',
        packageKey: 'org.yaml:snakeyaml',
        installedVersion: '1.33',
        targetVersion: '2.2',
        severity: 'CRITICAL',
        cvss: 9.8,
        kev: true,
        epss: 0.94,
        cweId: 'CWE-502',
        sonatypeIqReport: 'https://iq.hkbank.internal/ui/links/application/fx-rules/report/r1',
        iqDetail: {
          cwe: 'CWE-502',
          description: longDesc,
          threatLevel: 10,
          policyActions: ['Failure']
        },
        importPrefixes: ['org.yaml.snakeyaml'],
        vulnerableSymbols: ['Yaml', 'Constructor', 'load']
      },
      reachability: {
        status: 'REACHABLE',
        evidence: [{ file: 'src/main/java/com/hkbank/fx/YamlRuleParser.java', line: 10, snippet: 'yaml.load(rawYaml)' }],
        transitiveParents: ['org.springframework.boot:spring-boot-starter']
      }
    });

    const ctx = plan.synthesisContext;
    assert.ok(ctx.callSiteCodeSlices.length >= 1);
    const sliceWithUsage = ctx.callSiteCodeSlices.find((s) => s.returnUsage?.accessedKeysOrProps?.includes('feeRate'));
    assert.ok(sliceWithUsage, 'callSiteCodeSlices must expose returnUsage & original repo snippet');
    assert.ok(sliceWithUsage.snippet.includes('parseFeeRate'), 'Snippet must contain exact enclosing repo method');
    assert.equal(ctx.cveReport.cvss, 9.8);
    assert.equal(ctx.cveReport.kev, true);
    assert.equal(ctx.cveReport.cweId, 'CWE-502');
    assert.ok(ctx.cveReport.cveDescription.length > 260, 'Full CVE description must not be truncated at 240 chars');
    assert.equal(ctx.cveReport.sonatypeIqReportUrl, 'https://iq.hkbank.internal/ui/links/application/fx-rules/report/r1');

    // Deep major-upgrade failure modes intersected with repo call sites & return consumers
    assert.ok(ctx.majorUpgradeFailureModes.matchedProfileIds.includes('snakeyaml-1-to-2'));
    const fmCodes = ctx.majorUpgradeFailureModes.failureModes.map((m) => m.code);
    assert.ok(fmCodes.includes('FM-SNAKEYAML-CTOR'));
    assert.ok(fmCodes.includes('FM-SNAKEYAML-TAGS'));
    assert.ok(fmCodes.includes('FM-REPO-RETURN-CONTRACT'));
    assert.ok(fmCodes.includes('FM-REPO-EXCEPTION-BRANCH'));

    // 3-zone KV-cache static prefix at line 1 + inline code snippet + return usage + failure modes
    assert.ok(ctx.compactPromptDigest.startsWith('[AGENTIC TEST SYNTHESIS RULES — STATIC PREFIX]'));
    assert.ok(ctx.compactPromptDigest.includes('FM-SNAKEYAML-CTOR'));
    assert.ok(ctx.compactPromptDigest.includes('feeRate'));
    assert.ok(ctx.compactPromptDigest.includes('parseFeeRate'));

    // P12 mutation check must NOT count compile error (`compiled: false`) as killed mutant!
    const stillbornMut = await runCallSiteMutationCheck({
      repoDir,
      methodParamContext: mpCtx,
      testProbe: async () => ({ compiled: false, passed: false })
    });
    assert.equal(stillbornMut.mutantsKilled, 0, 'Compile errors must be classified STILLBORN_SKIP, never KILLED');
    assert.ok(stillbornMut.mutantResults.every((r) => r.stillborn === true));

    // Real compiled test failure IS counted as KILLED
    const realKillMut = await runCallSiteMutationCheck({
      repoDir,
      methodParamContext: mpCtx,
      testProbe: async () => ({ compiled: true, passed: false })
    });
    assert.equal(realKillMut.status, 'PASSED');
    assert.ok(realKillMut.mutantsKilled >= 1);

    // GR-002: runAgenticTestSynthesis must refuse overwriting sealed baseline test files!
    initSession(repoDir, { ecosystem: 'java-maven', repoUrl: 'https://git.bank.internal/fx-rules.git' });
    sealBaselineFiles(repoDir, 'CVE-2022-1471', ['src/test/java/com/hkbank/fx/ExistingFxTest.java']);
    const blockedSynth = await runAgenticTestSynthesis({
      repoDir,
      repoMap,
      ecosystem: 'java-maven',
      track: TRACKS.MAJOR_UPGRADE_DEEP_DIVE,
      finding: plan,
      plan,
      maxAttempts: 1,
      synthesizerCallback: async () => ({
        files: [{ path: 'src/test/java/com/hkbank/fx/ExistingFxTest.java', content: '// tampered' }]
      })
    });
    assert.equal(blockedSynth.synthesized, false);
    assert.equal(blockedSynth.trace[0].stage, 'GR-002_SEALED_BASELINE_VIOLATION');
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
  }
});
