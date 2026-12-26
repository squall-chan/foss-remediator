import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import {
  detectRuntimeMismatchFromBuildLog,
  planRuntimeMismatchCandidates
} from '../lib/runtime-resolver.mjs';
import { openCyberLedger } from '../lib/ledger-store.mjs';
import { runDynamicRemediationLoop } from '../lib/dynamic-remediation-loop.mjs';
import { runAppBuildAndPatchPhase } from '../lib/portfolio-orchestrator.mjs';
import { runAutonomousRsiCycle } from '../core/intelligence/rsi-evolver.mjs';
import { clearRsiOverlayCache, loadRsiStrategyPriorsOverlay } from '../core/intelligence/rsi-overlay-loader.mjs';

function makeTmpDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

const FAKE_JDKS = [
  { runtimeKind: 'jdk', major: 11, version: '11', home: '/jdks/jdk-11', binDir: '/jdks/jdk-11/bin' },
  { runtimeKind: 'jdk', major: 17, version: '17', home: '/jdks/jdk-17', binDir: '/jdks/jdk-17/bin' },
  { runtimeKind: 'jdk', major: 21, version: '21', home: '/jdks/jdk-21', binDir: '/jdks/jdk-21/bin' }
];

const FAKE_NODES = [
  { runtimeKind: 'node', major: 16, version: '16', home: '/nodes/v16.20.2', binDir: '/nodes/v16.20.2/bin' },
  { runtimeKind: 'node', major: 18, version: '18', home: '/nodes/v18.20.4', binDir: '/nodes/v18.20.4/bin' },
  { runtimeKind: 'node', major: 20, version: '20', home: '/nodes/v20.18.0', binDir: '/nodes/v20.18.0/bin' },
  { runtimeKind: 'node', major: 22, version: '22', home: '/nodes/v22.11.0', binDir: '/nodes/v22.11.0/bin' }
];

test('v20-tc-1: detectRuntimeMismatchFromBuildLog & planRuntimeMismatchCandidates classify JDK 17<->21 & Node 16/18/20/22 mismatches and respect RSI prior + anti-repeat avoid list', () => {
  // Java/JDK real-world mismatch signals
  const mClass65 = detectRuntimeMismatchFromBuildLog('bad class file: class file has wrong version 65.0, should be 61.0');
  assert.equal(mClass65.mismatched, true);
  assert.equal(mClass65.runtimeKind, 'jdk');
  assert.equal(mClass65.requiredVersion, '21');
  assert.equal(mClass65.detectedCurrentMajor, 17);
  assert.equal(mClass65.direction, 'UPGRADE');
  assert.equal(mClass65.mismatchSignature, 'jdk:classfile-65-vs-61');

  const mAsm65 = detectRuntimeMismatchFromBuildLog('java.lang.IllegalArgumentException: Unsupported class file major version 65');
  assert.equal(mAsm65.mismatched, true);
  assert.equal(mAsm65.runtimeKind, 'jdk');
  assert.equal(mAsm65.direction, 'DOWNGRADE');
  assert.equal(mAsm65.requiredVersion, '17');

  const mSrc8 = detectRuntimeMismatchFromBuildLog('[ERROR] Source option 8 is no longer supported. Use 11 or later.');
  assert.equal(mSrc8.mismatched, true);
  assert.equal(mSrc8.runtimeKind, 'jdk');
  assert.equal(mSrc8.direction, 'DOWNGRADE');

  const mEnforcer = detectRuntimeMismatchFromBuildLog('Rule 0: org.apache.maven.enforcer.rules.version.RequireJavaVersion failed: Detected JDK Version: 21.0.4 is not in the allowed range [17,21).');
  assert.equal(mEnforcer.mismatched, true);
  assert.equal(mEnforcer.requiredVersion, '17');
  assert.equal(mEnforcer.detectedCurrentMajor, 21);

  const mJdk21Api = detectRuntimeMismatchFromBuildLog('error: patterns in switch statements are not supported in -source 17');
  assert.equal(mJdk21Api.mismatched, true);
  assert.equal(mJdk21Api.requiredVersion, '21');

  // Node.js / npm real-world mismatch signals
  const mOssl = detectRuntimeMismatchFromBuildLog('Error: error:0308010C:digital envelope routines::unsupported (code: ERR_OSSL_EVP_UNSUPPORTED)');
  assert.equal(mOssl.mismatched, true);
  assert.equal(mOssl.runtimeKind, 'node');
  assert.equal(mOssl.direction, 'DOWNGRADE');
  assert.equal(mOssl.mismatchSignature, 'node:err-ossl-evp-unsupported');

  const mAbi = detectRuntimeMismatchFromBuildLog('Error: The module was compiled against a different Node.js version using NODE_MODULE_VERSION 108. This version requires NODE_MODULE_VERSION 127.');
  assert.equal(mAbi.mismatched, true);
  assert.equal(mAbi.runtimeKind, 'node');
  assert.equal(mAbi.mismatchSignature, 'node:native-abi-mismatch');

  const mEsm = detectRuntimeMismatchFromBuildLog('Error [ERR_REQUIRE_ESM]: require() of ES Module not supported.');
  assert.equal(mEsm.mismatched, true);
  assert.equal(mEsm.runtimeKind, 'node');
  assert.equal(mEsm.direction, 'UPGRADE');
  assert.equal(mEsm.requiredVersion, '22');

  // Multi-candidate planning prioritizes RSI trajectory prior first & NEVER repeats avoided/current versions
  const cands = planRuntimeMismatchCandidates({
    runtimeKind: 'node',
    mismatch: mOssl,
    installedRuntimes: FAKE_NODES,
    currentVersion: '22',
    learnedPrior: { recommendedVersion: '18', source: 'RSI_BANDIT_SIGNATURE', avoidVersions: ['20'] },
    avoidVersions: ['22'],
    maxCandidates: 3
  });
  assert.deepEqual(
    cands.map((c) => c.version),
    ['18', '16'],
    'RSI prior 18 must come first, followed by fallback 16, strictly excluding current 22 and avoided 20'
  );
  assert.equal(cands[0].source, 'RSI_BANDIT_SIGNATURE');
});

test('v20-tc-2: Dynamic OODA loop never gives up after 1 npm toolchain mismatch — iterates Node 22 -> 16 -> 18, recovers, and persists failed/winning trajectory & Repo DNA into RSI memory', async () => {
  const dir = makeTmpDir('foss-v20-ooda-npm-');
  const repoDir = path.join(dir, 'legacy-portal');
  fs.mkdirSync(repoDir, { recursive: true });
  fs.writeFileSync(path.join(repoDir, 'package.json'), JSON.stringify({ name: 'legacy-portal', dependencies: { axios: '1.7.9' } }), 'utf8');
  const ledger = openCyberLedger(path.join(dir, 'ledger'));
  try {
    const triedNodeHomes = [];
    const oodaRes = await runDynamicRemediationLoop({
      repoDir,
      applicationId: 'legacy-portal-app',
      appName: 'legacy-portal',
      orgUnit: 'digital-channels',
      ecosystem: 'node-npm',
      ledger,
      installedRuntimesByKind: { node: FAKE_NODES },
      activeCves: [{ cveId: 'CVE-2023-45857', packageKey: 'axios', installedVersion: '1.5.0', targetVersion: '1.7.9' }],
      initialBuildResult: {
        passed: false,
        exitCode: 1,
        error: 'Error: error:0308010C:digital envelope routines::unsupported ERR_OSSL_EVP_UNSUPPORTED'
      },
      buildProbe: async ({ runtimeEnv }) => {
        const home = runtimeEnv?.NODE_HOME || '';
        triedNodeHomes.push(home);
        if (home.includes('v16')) {
          return {
            passed: false,
            exitCode: 1,
            error: 'Error: Module compiled against different NODE_MODULE_VERSION 108 vs NODE_MODULE_VERSION 93'
          };
        }
        if (home.includes('v18')) {
          return { passed: true, exitCode: 0, output: 'vitest: 14 passed' };
        }
        return { passed: false, exitCode: 1, error: 'ERR_OSSL_EVP_UNSUPPORTED' };
      }
    });

    assert.equal(oodaRes.recovered, true);
    assert.equal(oodaRes.buildStatus, 'BUILD_PASSED_AFTER_RUNTIME_SWITCH');
    assert.equal(oodaRes.selectedRuntime?.runtimeKind, 'node');
    assert.equal(oodaRes.selectedRuntime?.version, '18');
    assert.equal(triedNodeHomes.length, 2, 'must iterate from failed Node 16 to winning Node 18 without giving up');
    assert.ok(triedNodeHomes[0].includes('v16'));
    assert.ok(triedNodeHomes[1].includes('v18'));

    // Verify full RSI trajectory, bandit stats, negative anti-repeat memory & Repo DNA persistence!
    const prior = ledger.memory.recallToolchainRuntimePrior({
      ecosystem: 'node-npm',
      runtimeKind: 'node',
      mismatchSignature: 'node:err-ossl-evp-unsupported',
      orgUnit: 'digital-channels',
      applicationId: 'legacy-portal-app',
      installedVersions: ['16', '18', '20', '22']
    });
    assert.equal(prior.recommendedVersion, '18');
    assert.ok(prior.avoidVersions.includes('16'), 'failed Node 16 must be recorded in avoidVersions so it is NEVER repeated');

    const dna = ledger.memory.getRepoProfile('legacy-portal-app');
    assert.equal(dna?.learnedRuntime?.runtimeKind, 'node');
    assert.equal(dna?.learnedRuntime?.version, '18');

    const traj = ledger.db
      .prepare(`SELECT error_archetype, winning_action, failed_actions_json, final_outcome FROM memory_trajectories WHERE error_archetype = 'RUNTIME_TOOLCHAIN_MISMATCH'`)
      .get();
    assert.equal(traj?.final_outcome, 'CLEARED');
    assert.equal(traj?.winning_action, 'SWITCH_RUNTIME:node@18');
    assert.ok(String(traj?.failed_actions_json || '').includes('SWITCH_RUNTIME:node@16'));
  } finally {
    ledger.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('v20-tc-3: End-to-end RSI Toolchain Learning across sibling repos — Repo A hits JDK 21->17 mismatch on baseline, Auto-RSI promotes strategy-priors.json, and sibling Repo B shoots straight to JDK 17 on Pass 1', async () => {
  const dir = makeTmpDir('foss-v20-sibling-jdk-');
  const ledgerDir = path.join(dir, 'ledger');
  const overlayDir = path.join(dir, 'rsi-overlays');
  fs.mkdirSync(overlayDir, { recursive: true });
  clearRsiOverlayCache();

  const makeMavenRepo = (name) => {
    const rDir = path.join(dir, name);
    fs.mkdirSync(path.join(rDir, 'src/main/java/com/bank'), { recursive: true });
    // Unpinned <java.version> in child pom.xml — inherits corporate parent `com.bank:boot2-parent` bound to JDK 17
    fs.writeFileSync(
      path.join(rDir, 'pom.xml'),
      `<project>
  <modelVersion>4.0.0</modelVersion>
  <parent>
    <groupId>com.bank</groupId>
    <artifactId>boot2-parent</artifactId>
    <version>2.7.18</version>
  </parent>
  <artifactId>${name}</artifactId>
  <dependencies>
    <dependency>
      <groupId>org.apache.commons</groupId>
      <artifactId>commons-text</artifactId>
      <version>1.9</version>
    </dependency>
  </dependencies>
</project>`,
      'utf8'
    );
    fs.writeFileSync(
      path.join(rDir, 'src/main/java/com/bank/App.java'),
      'package com.bank; public class App { public String ok() { return "ok"; } }\n',
      'utf8'
    );
    return rDir;
  };

  const repoA = makeMavenRepo('svc-alpha');
  const repoB = makeMavenRepo('svc-beta');
  const ledger = openCyberLedger(ledgerDir);
  const freshLedger = openCyberLedger(path.join(dir, 'fresh-ledger'));

  try {
    const repoARuntimesSeen = [];
    const resA = await runAppBuildAndPatchPhase({
      repoUrl: 'https://git.corp/svc-alpha',
      appName: 'svc-alpha',
      applicationId: 'svc-alpha',
      orgUnit: 'payments-bu',
      repoDir: repoA,
      rows: [{ cveId: 'CVE-2022-42889', packageKey: 'org.apache.commons:commons-text', installedVersion: '1.9', fixedVersions: ['1.10.0'] }],
      nexusVersionMap: { 'org.apache.commons:commons-text': { availableVersions: ['1.9', '1.10.0', '1.12.0'], quarantinedVersions: [] } },
      installedJdks: FAKE_JDKS,
      ledger,
      offline: true,
      skipBuildExec: true,
      verifyBuild: true,
      baselineProbe: async ({ runtimeEnv }) => {
        const jh = runtimeEnv?.JAVA_HOME || '/jdks/jdk-21';
        repoARuntimesSeen.push(`baseline:${jh}`);
        if (jh.includes('jdk-17')) return { passed: true, exitCode: 0, output: 'Tests run: 5, Failures: 0' };
        return {
          passed: false,
          exitCode: 1,
          error: 'Rule 0: RequireJavaVersion failed: Detected JDK Version: 21.0.4 is not in the allowed range [17,21).'
        };
      },
      postBuildProbe: async ({ runtimeEnv }) => {
        const jh = runtimeEnv?.JAVA_HOME || '/jdks/jdk-21';
        repoARuntimesSeen.push(`post:${jh}`);
        if (jh.includes('jdk-17')) return { passed: true, exitCode: 0, testsExecuted: 5, output: 'Tests run: 5, Failures: 0' };
        return {
          passed: false,
          exitCode: 1,
          error: 'Rule 0: RequireJavaVersion failed: Detected JDK Version: 21.0.4 is not in the allowed range [17,21).'
        };
      }
    });

    assert.equal(resA.buildVerified, true, 'Repo A must recover from JDK 21->17 mismatch instead of failing');
    assert.equal(resA.rsiPerformanceReplay?.discoveredWinningRuntime?.runtimeKind, 'jdk');
    assert.equal(resA.rsiPerformanceReplay?.discoveredWinningRuntime?.version, '17');
    assert.ok(repoARuntimesSeen.some((s) => s.startsWith('baseline:') && s.includes('jdk-21')), 'Initial baseline starts on host default JDK 21');
    assert.ok(repoARuntimesSeen.some((s) => s.startsWith('baseline:') && s.includes('jdk-17')), 'Baseline auto-switches to JDK 17 without giving up');
    assert.ok(repoARuntimesSeen.some((s) => s.startsWith('post:') && s.includes('jdk-17')), 'Post-patch build reuses winning JDK 17 immediately');

    // Run Zero-HITL Autonomous RSI Cycle -> auto-promotes TOOLCHAIN_RUNTIME priors into strategy-priors.json!
    const cycle = await runAutonomousRsiCycle({
      repoRoot: process.cwd(),
      ledger,
      overlayDir,
      minSamples: 1
    });
    assert.equal(cycle.evolution.autoPromoted, true);
    assert.equal(cycle.evolution.status, 'AUTO_PROMOTED_LIVE');
    const l3Priors = loadRsiStrategyPriorsOverlay({ armType: 'TOOLCHAIN_RUNTIME', overlayDir });
    assert.ok(
      l3Priors.some((p) => p.armId === 'jdk@17' && p.winRate >= 0.9),
      'Autonomous RSI must promote winning jdk@17 prior into strategy-priors.json'
    );

    // Sibling Repo B (brand-new app sharing com.bank:boot2-parent, unpinned pom.xml) shoots straight to JDK 17 on Pass 1!
    const repoBRuntimesSeen = [];
    const resB = await runAppBuildAndPatchPhase({
      repoUrl: 'https://git.corp/svc-beta',
      appName: 'svc-beta',
      applicationId: 'svc-beta',
      orgUnit: 'payments-bu',
      repoDir: repoB,
      rows: [{ cveId: 'CVE-2022-42889', packageKey: 'org.apache.commons:commons-text', installedVersion: '1.9', fixedVersions: ['1.10.0'] }],
      nexusVersionMap: { 'org.apache.commons:commons-text': { availableVersions: ['1.9', '1.10.0', '1.12.0'], quarantinedVersions: [] } },
      installedJdks: FAKE_JDKS,
      ledger,
      offline: true,
      skipBuildExec: true,
      verifyBuild: true,
      baselineProbe: async ({ runtimeEnv }) => {
        const jh = runtimeEnv?.JAVA_HOME || '/jdks/jdk-21';
        repoBRuntimesSeen.push(`baseline:${jh}`);
        if (jh.includes('jdk-17')) return { passed: true, exitCode: 0, output: 'Tests run: 5, Failures: 0' };
        return { passed: false, exitCode: 1, error: 'Detected JDK Version: 21.0.4 is not in the allowed range [17,21).' };
      },
      postBuildProbe: async ({ runtimeEnv }) => {
        const jh = runtimeEnv?.JAVA_HOME || '/jdks/jdk-21';
        repoBRuntimesSeen.push(`post:${jh}`);
        if (jh.includes('jdk-17')) return { passed: true, exitCode: 0, testsExecuted: 5, output: 'Tests run: 5, Failures: 0' };
        return { passed: false, exitCode: 1, error: 'Detected JDK Version: 21.0.4 is not in the allowed range [17,21).' };
      }
    });

    assert.equal(resB.buildVerified, true);
    assert.equal(resB.rsiPerformanceReplay?.replayedLearnedRuntime?.version, '17');
    assert.equal(resB.rsiPerformanceReplay?.runtimeSwitchHistory?.length, 0, 'Sibling Repo B must shoot straight to JDK 17 with 0 mismatch retries!');
    assert.deepEqual(repoBRuntimesSeen, ['baseline:/jdks/jdk-17', 'post:/jdks/jdk-17']);

    // Even a brand-new ledger reading ONLY the promoted Level-3 strategy-priors.json overlay recalls jdk@17!
    const coldPrior = freshLedger.memory.recallToolchainRuntimePrior({
      ecosystem: 'java-maven',
      runtimeKind: 'jdk',
      parentBomFamily: 'com.bank:boot2-parent',
      orgUnit: 'payments-bu',
      installedVersions: ['11', '17', '21'],
      overlayDir
    });
    assert.equal(coldPrior.recommendedVersion, '17');
    assert.equal(coldPrior.source, 'RSI_L3_OVERLAY_PRIOR');
  } finally {
    clearRsiOverlayCache();
    ledger.close();
    freshLedger.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
