import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  buildDotnetAcceleration,
  buildGenericToolchainAcceleration,
  buildMavenAcceleration,
  buildNodeAcceleration,
  buildPythonAcceleration,
  detectWindowsDevDrive
} from '../lib/build-accelerator.mjs';
import { buildParallelMavenFlags } from '../../adapters/java-maven/adapter.mjs';
import { verify as verifyDotnet } from '../../adapters/dotnet-nuget/adapter.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '../..');

function mkTmp(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('accel-1: Maven acceleration selects rwlock-local solo vs file-lock multi-JVM, C1 MAVEN_OPTS, Surefire reuseForks, -o offline, and zero GR-003 test skips', () => {
  // Solo JVM run on 8 cores (multi-module): rwlock-local, C1 MAVEN_OPTS, reuseForks, -o offline,
  // and hierarchical budget reactorThreads * forkCount <= 8 (-T 8 + -DforkCount=1 prevents 8x4=32 JVM thrashing!)
  const solo = buildMavenAcceleration({
    args: ['test'],
    activeWorkers: 1,
    effectiveCores: 8,
    offline: true,
    skipQualityPlugins: true,
    isMultiModule: true,
    env: {}
  });
  assert.equal(solo.lockFactory, 'rwlock-local');
  assert.ok(solo.extraFlags.includes('-Daether.syncContext.named.factory=rwlock-local'));
  assert.ok(solo.extraFlags.includes('-o'));
  assert.ok(solo.extraFlags.includes('-DreuseForks=true'));
  assert.ok(solo.extraFlags.includes('-DforkCount=1'));
  assert.ok(solo.extraFlags.includes('-T') && solo.extraFlags.includes('8'));
  assert.ok(solo.extraFlags.includes('-Dcheckstyle.skip=true'));
  assert.equal(solo.extraFlags.some((f) => /skipTests|skipITs/i.test(f)), false, 'GR-003: NEVER skip tests or ITs');
  assert.match(solo.extraEnv.MAVEN_OPTS, /-XX:\+TieredCompilation -XX:TieredStopAtLevel=1/);

  // Single-module solo JVM run on 8 cores: no -T, uses -DforkCount=4 safely!
  const soloSingle = buildMavenAcceleration({
    args: ['test'],
    activeWorkers: 1,
    effectiveCores: 8,
    isMultiModule: false,
    env: {}
  });
  assert.equal(soloSingle.extraFlags.includes('-T'), false);
  assert.ok(soloSingle.extraFlags.includes('-DforkCount=4'));

  // Multi-JVM portfolio run (4 active workers on 8 cores): switches to file-lock + hierarchical -T 2 + -DforkCount=1
  const multi = buildMavenAcceleration({
    args: ['test'],
    activeWorkers: 4,
    effectiveCores: 8,
    isMultiModule: true,
    env: { MAVEN_OPTS: '-Xmx1g' }
  });
  assert.equal(multi.lockFactory, 'file-lock');
  assert.ok(multi.extraFlags.includes('-Daether.syncContext.named.factory=file-lock'));
  assert.ok(multi.extraFlags.includes('-DforkCount=1'));
  assert.ok(multi.extraFlags.includes('-T') && multi.extraFlags.includes('2'));
  assert.match(multi.extraEnv.MAVEN_OPTS, /^-Xmx1g -XX:\+TieredCompilation -XX:TieredStopAtLevel=1$/);

  // dependency:tree NEVER receives -T or -DreuseForks; mvnd skips -T & C1 MAVEN_OPTS
  const depTree = buildMavenAcceleration({ args: ['dependency:tree'], activeWorkers: 1, effectiveCores: 8, isMultiModule: true, env: {} });
  assert.equal(depTree.extraFlags.includes('-T'), false);
  assert.equal(depTree.extraFlags.includes('-DreuseForks=true'), false);

  const mvnd = buildMavenAcceleration({ args: ['test'], activeWorkers: 1, effectiveCores: 8, isMultiModule: true, isMvnd: true, env: {} });
  assert.equal(mvnd.extraFlags.includes('-T'), false);
  assert.equal(mvnd.extraEnv.MAVEN_OPTS, undefined);

  // Adapter wrapper preserves localRepoPrefix & offline
  const tmpRepo = mkTmp('foss-accel-mvn-');
  try {
    fs.writeFileSync(path.join(tmpRepo, 'pom.xml'), '<project><modules><module>m1</module></modules></project>', 'utf8');
    const flags = buildParallelMavenFlags(tmpRepo, ['test'], { activeWorkers: 2, offline: true, localRepoPrefix: 'run-42' });
    assert.ok(flags.includes('-o'));
    assert.ok(flags.includes('-Daether.enhancedLocalRepository.localPrefix=run-42'));
    assert.ok(flags.includes('-Daether.syncContext.named.factory=file-lock'));
  } finally {
    fs.rmSync(tmpRepo, { recursive: true, force: true });
  }
});

test('accel-2: Node/TS (NODE_COMPILE_CACHE, Vitest/Jest --maxWorkers, tsgo) and Python (uv, pytest-xdist worksteal) accelerators respect thread budget', () => {
  const scratch = path.join(os.tmpdir(), 'fast-scratch-test');
  const vitest = buildNodeAcceleration({
    testScript: 'vitest',
    activeWorkers: 2,
    effectiveCores: 8,
    scratchDir: scratch,
    env: {},
    pathProbe: (c) => c === 'tsgo'
  });
  assert.equal(vitest.threadBudget, 4);
  assert.equal(vitest.tsgoAvailable, true);
  assert.equal(vitest.extraEnv.NODE_COMPILE_CACHE, path.join(scratch, 'foss-node-compile-cache'));
  assert.deepEqual(vitest.testArgs, ['test', '--', '--run', '--maxWorkers=4']);

  const jest = buildNodeAcceleration({ testScript: 'jest', activeWorkers: 4, effectiveCores: 8, env: {}, pathProbe: () => false });
  assert.deepEqual(jest.testArgs, ['test', '--', '--maxWorkers=2', '--cache']);

  const tmpPy = mkTmp('foss-accel-py-');
  try {
    fs.mkdirSync(path.join(tmpPy, '.venv', 'Lib', 'site-packages', 'xdist'), { recursive: true });
    const py = buildPythonAcceleration({
      repoDir: tmpPy,
      activeWorkers: 2,
      effectiveCores: 8,
      offline: true,
      failFast: true,
      env: {},
      pathProbe: (c) => c === 'uv'
    });
    assert.equal(py.uvAvailable, true);
    assert.equal(py.xdistAvailable, true);
    assert.deepEqual(py.pytestArgs, ['-q', '-x', '-n', '4', '--dist=worksteal']);
    assert.equal(py.syncCommand, 'uv pip install --offline -r requirements.txt');

    // When thread budget === 1 (high portfolio concurrency), do not spawn xdist sub-workers
    const pySoloSlot = buildPythonAcceleration({
      repoDir: tmpPy,
      activeWorkers: 8,
      effectiveCores: 8,
      env: {},
      pathProbe: () => false
    });
    assert.deepEqual(pySoloSlot.pytestArgs, ['-q']);
    assert.match(pySoloSlot.syncCommand, /pip install --prefer-binary/);
  } finally {
    fs.rmSync(tmpPy, { recursive: true, force: true });
  }
});

test('accel-3: .NET 9/10 MTP, Gradle 8/9, Go 1.25, Rust (sccache+CARGO_INCREMENTAL=0+mold+nextest), Ruby YJIT, and PHP ParaTest accelerators work cleanly', async () => {
  const tmpDir = mkTmp('foss-accel-poly-');
  try {
    // .NET 10 MTP + packages.lock.json + decoupled flags
    fs.writeFileSync(path.join(tmpDir, 'global.json'), JSON.stringify({ test: { runner: 'Microsoft.Testing.Platform' } }), 'utf8');
    fs.writeFileSync(path.join(tmpDir, 'packages.lock.json'), '{}', 'utf8');
    const dn = buildDotnetAcceleration({
      repoDir: tmpDir,
      activeWorkers: 2,
      effectiveCores: 8,
      noRestore: true,
      noBuild: true,
      ephemeralCi: true,
      filter: 'Category=Fast',
      env: {}
    });
    assert.equal(dn.usesMtp, true);
    assert.equal(dn.hasLockFile, true);
    assert.ok(dn.restoreArgs.includes('--locked-mode'));
    assert.ok(dn.args.includes('-m:4') && dn.args.includes('--no-restore') && dn.args.includes('--no-build'));
    assert.ok(dn.args.includes('/p:UseSharedCompilation=false') && dn.args.includes('/nr:false'));
    assert.equal(dn.extraEnv.DOTNET_CLI_TELEMETRY_OPTOUT, '1');

    // Verify dotnet adapter parses .NET 10 MTP test counts accurately (STOP-003)
    const dnVerify = await verifyDotnet(tmpDir, {
      activeWorkers: 2,
      noRestore: true,
      spawnImpl: async () => ({
        status: 0,
        stdout: 'Test run summary: Passed! - total: 12, failed: 0, succeeded: 12, skipped: 0',
        stderr: ''
      })
    });
    assert.equal(dnVerify.passed, true);
    assert.equal(dnVerify.testsExecuted, 12);

    // Gradle 8/9
    const gr = buildGenericToolchainAcceleration({
      ecosystem: 'java-gradle',
      cmdLine: './gradlew test',
      activeWorkers: 2,
      effectiveCores: 8,
      offline: true,
      ephemeralCi: true,
      env: {}
    });
    assert.match(gr.cmdLine, /--build-cache --parallel --max-workers=4 --configuration-cache --offline --no-daemon/);

    // Go
    const goAcc = buildGenericToolchainAcceleration({
      ecosystem: 'go-mod',
      cmdLine: 'go test ./...',
      activeWorkers: 2,
      effectiveCores: 8,
      env: {}
    });
    assert.equal(goAcc.extraEnv.GOMAXPROCS, '4');
    assert.equal(goAcc.cmdLine, 'go test -p 4 -parallel 4 ./...');

    // Rust: sccache forces CARGO_INCREMENTAL=0 + mold linker on Linux + cargo-nextest + --locked --offline
    fs.writeFileSync(path.join(tmpDir, 'Cargo.lock'), '# lock\n', 'utf8');
    const rs = buildGenericToolchainAcceleration({
      ecosystem: 'rust-cargo',
      cmdLine: 'cargo test',
      repoDir: tmpDir,
      activeWorkers: 2,
      effectiveCores: 8,
      offline: true,
      platform: 'linux',
      env: {},
      pathProbe: (c) => ['sccache', 'mold', 'cargo-nextest'].includes(c)
    });
    assert.equal(rs.extraEnv.RUSTC_WRAPPER, 'sccache');
    assert.equal(rs.extraEnv.CARGO_INCREMENTAL, '0');
    assert.match(rs.extraEnv.RUSTFLAGS, /-C link-arg=-fuse-ld=mold/);
    assert.equal(rs.cmdLine, 'cargo nextest run -j 4 --offline --locked');

    // Ruby YJIT
    const rb = buildGenericToolchainAcceleration({ ecosystem: 'ruby-bundler', cmdLine: 'bundle exec rspec', env: {} });
    assert.equal(rb.extraEnv.RUBY_YJIT_ENABLE, '1');

    // PHP ParaTest
    fs.mkdirSync(path.join(tmpDir, 'vendor', 'bin'), { recursive: true });
    fs.writeFileSync(path.join(tmpDir, 'vendor', 'bin', 'paratest'), '#!/usr/bin/env php\n', 'utf8');
    const php = buildGenericToolchainAcceleration({
      ecosystem: 'php-composer',
      cmdLine: 'vendor/bin/phpunit',
      repoDir: tmpDir,
      activeWorkers: 2,
      effectiveCores: 8,
      env: {}
    });
    assert.equal(php.cmdLine, 'vendor/bin/paratest -p 4');
    assert.equal(php.extraEnv.COMPOSER_MEMORY_LIMIT, '-1');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('accel-4: Windows Dev Drive detection, GR-003 accelerator guard, and standalone lite-gate.mjs accelerated sanitized env', async () => {
  // Windows Dev Drive (ReFS) vs NTFS vs Linux
  const refs = detectWindowsDevDrive('D:\\work\\repo', { platform: 'win32', probeFn: () => 'ReFS' });
  assert.equal(refs.applicable, true);
  assert.equal(refs.isDevDrive, true);
  assert.equal(refs.fsType, 'REFS');

  const ntfs = detectWindowsDevDrive('C:\\work\\repo', { platform: 'win32', probeFn: () => 'NTFS' });
  assert.equal(ntfs.isDevDrive, false);
  assert.equal(ntfs.fsType, 'NTFS');

  const linux = detectWindowsDevDrive('/work/repo', { platform: 'linux' });
  assert.equal(linux.applicable, false);

  // Hard GR-003 self-check rejects any forbidden skip flag
  assert.throws(
    () => buildGenericToolchainAcceleration({ ecosystem: 'java-gradle', cmdLine: './gradlew test -x test' }),
    /GR-003 invariant violation/
  );

  // Standalone lite-gate.mjs injects NODE_COMPILE_CACHE & MAVEN_OPTS while still stripping GR-004 secrets
  const liteGatePath = path.join(ROOT, 'packages', 'foss-remediator-opencode-kit', '.opencode', 'skills', 'foss-remediator', 'scripts', 'lite-gate.mjs');
  const { verifyBuildLiteAsync } = await import(`file:///${liteGatePath.replace(/\\/g, '/')}`);
  const tmpRepo = mkTmp('foss-lite-accel-');
  process.env.TEST_ACCEL_SECRET_TOKEN = 'must-not-leak';
  try {
    const res = await verifyBuildLiteAsync(tmpRepo, {
      cmd: `node -e "console.log('Tests run: 1'); console.log('CACHE=' + Boolean(process.env.NODE_COMPILE_CACHE)); console.log('MVN=' + (process.env.MAVEN_OPTS || '')); console.log('TOK=' + (process.env.TEST_ACCEL_SECRET_TOKEN || 'CLEAN'))"`,
      tier: '1'
    });
    assert.equal(res.ok, true);
    assert.match(res.tailExcerpt, /CACHE=true/);
    assert.match(res.tailExcerpt, /TieredStopAtLevel=1/);
    assert.match(res.tailExcerpt, /TOK=CLEAN/);
  } finally {
    delete process.env.TEST_ACCEL_SECRET_TOKEN;
    fs.rmSync(tmpRepo, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  }
});
