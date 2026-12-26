/**
 * SOTA Polyglot Build & Test Acceleration Engine (Architecture Principle #15)
 *
 * Pure zero-dependency Node.js module optimizing build and test velocity across
 * all 9 ecosystems + OS/VM I/O layers while STRICTLY preserving:
 *   - GR-003 (zero test-skip shortcuts)
 *   - GR-004 (sanitized env, --ignore-scripts / --no-scripts)
 *   - STOP-003 (mandatory real native build + testsExecuted >= 1)
 */
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { extractScopedNpmRegistries, isPublicRegistryUrl, filterAndRankRegistriesForEcosystem } from './nexus-registry.mjs';
import { computePerWorkerThreadBudget } from './runtime-context.mjs';

const FORBIDDEN_GR003_RE =
  /(?:^|\s)(?:-DskipTests(?:=true)?|-Dmaven\.test\.skip(?:=true)?|-DfailIfNoTests=false|-x\s+test\b|--skip-tests|--passWithNoTests|--no-verify)|\bgo\s+test[^\n]*\s-skip\b/i;

const _exeCache = new Map();
const _winFsTypeCache = new Map();

/**
 * Checks whether an executable binary exists on PATH (memoized when using default env/fs).
 */
export function hasExecutableOnPath(
  cmd,
  { pathEnv = process.env.PATH, platform = process.platform, existsFn = fs.existsSync } = {}
) {
  const isDefault = pathEnv === process.env.PATH && platform === process.platform && existsFn === fs.existsSync;
  const key = `${platform}:${cmd}`;
  if (isDefault && _exeCache.has(key)) return _exeCache.get(key);

  const delim = platform === 'win32' ? ';' : ':';
  const exts = platform === 'win32' ? ['.exe', '.cmd', '.bat', ''] : [''];
  const dirs = String(pathEnv || '').split(delim).filter(Boolean);
  let found = false;
  for (const dir of dirs) {
    for (const ext of exts) {
      const candidate = path.join(dir, `${cmd}${ext}`);
      try {
        if (existsFn(candidate)) {
          found = true;
          break;
        }
      } catch {
        // ignore permission error on unreachable PATH entry
      }
    }
    if (found) break;
  }
  if (isDefault) _exeCache.set(key, found);
  return found;
}

/**
 * Detects whether a Windows workspace sits on a ReFS Dev Drive vs. standard NTFS.
 * Used by env-preflight.mjs to surface high-ROI Windows I/O acceleration guidance.
 */
export function detectWindowsDevDrive(
  targetPath,
  { platform = process.platform, probeFn = null } = {}
) {
  if (platform !== 'win32') {
    return { applicable: false, isDevDrive: false, fsType: null, driveLetter: null };
  }
  const abs = path.resolve(targetPath || process.cwd());
  const m = abs.match(/^([A-Za-z]):/);
  const driveLetter = m ? m[1].toUpperCase() : null;
  if (!driveLetter) {
    return { applicable: false, isDevDrive: false, fsType: 'UNC', driveLetter: null };
  }
  if (!probeFn && _winFsTypeCache.has(driveLetter)) {
    return _winFsTypeCache.get(driveLetter);
  }

  let fsType = 'UNKNOWN';
  try {
    if (typeof probeFn === 'function') {
      fsType = String(probeFn(driveLetter) || 'UNKNOWN').trim().toUpperCase();
    } else {
      const ps = spawnSync(
        'powershell.exe',
        [
          '-NoProfile',
          '-NonInteractive',
          '-Command',
          `(Get-Volume -DriveLetter '${driveLetter}' -ErrorAction SilentlyContinue).FileSystemType`
        ],
        { encoding: 'utf8', timeout: 4000, windowsHide: true }
      );
      const out = String(ps.stdout || '').trim().toUpperCase();
      if (out) fsType = out;
    }
  } catch {
    fsType = 'UNKNOWN';
  }

  const info = {
    applicable: true,
    driveLetter,
    fsType,
    isDevDrive: fsType === 'REFS'
  };
  if (!probeFn) _winFsTypeCache.set(driveLetter, info);
  return info;
}

/**
 * Principle #15 Maven 3.9+/4 acceleration helper:
 *  - Auto-selects `rwlock-local` (in-memory zero-disk-churn) for solo JVM runs (`activeWorkers <= 1`)
 *    vs. `file-lock` (cross-JVM `.m2` safety) when `activeWorkers > 1`
 *  - Builds C1-only short-lived driver JVM `MAVEN_OPTS` (`-XX:+TieredCompilation -XX:TieredStopAtLevel=1`)
 *  - Injects Surefire `-DreuseForks=true` (and bounded `-DforkCount=<budget>` on test runs)
 *  - Supports post-warmup `-o` offline flag & strictly non-test quality-plugin skipping on OODA trials
 */
export function buildMavenAcceleration({
  args = [],
  activeWorkers = 1,
  effectiveCores = null,
  offline = false,
  reuseForks = true,
  skipQualityPlugins = false,
  isMultiModule = false,
  isMvnd = false,
  env = process.env
} = {}) {
  const budget = computePerWorkerThreadBudget({ activeWorkers, effectiveCores });
  const extraFlags = [];
  const hasFlag = (needle) => args.some((a) => String(a).includes(needle));
  const isDepTree = args.some((a) => String(a).includes('dependency:tree'));
  const isTestGoal = args.some((a) => /^(?:test|verify|integration-test|install|package)$/.test(String(a)));

  if (!args.includes('-B') && !args.includes('--batch-mode')) extraFlags.push('-B');
  if (!args.includes('-ntp') && !args.includes('--no-transfer-progress')) extraFlags.push('-ntp');
  if (!args.includes('-nsu') && !args.includes('--no-snapshot-updates')) extraFlags.push('-nsu');
  if (offline && !args.includes('-o') && !args.includes('--offline')) extraFlags.push('-o');

  // Named lock factory: rwlock-local eliminates Windows/NFS .locks disk I/O in solo JVM mode;
  // file-lock protects ~/.m2/repository against zip corruption when multiple Maven JVMs run in parallel!
  const lockFactory = Number(activeWorkers) > 1 ? 'file-lock' : 'rwlock-local';
  if (!hasFlag('aether.syncContext')) {
    extraFlags.push(`-Daether.syncContext.named.factory=${lockFactory}`);
  }
  if (!hasFlag('aether.connector.basic.threads')) {
    extraFlags.push('-Daether.connector.basic.threads=16');
  }
  if (!hasFlag('aether.metadataResolver.threads')) {
    extraFlags.push('-Daether.metadataResolver.threads=16');
  }
  if (!hasFlag('aether.connector.connectTimeout')) {
    extraFlags.push('-Daether.connector.connectTimeout=15000');
  }
  if (!hasFlag('aether.transport.http.requestTimeout')) {
    extraFlags.push('-Daether.transport.http.requestTimeout=45000');
    extraFlags.push('-Daether.connector.http.requestTimeout=45000');
  }
  if (!hasFlag('aether.transport.http.retryHandler.count')) {
    extraFlags.push('-Daether.transport.http.retryHandler.count=1');
    extraFlags.push('-Daether.connector.http.retryHandler.count=1');
  }
  if (!hasFlag('aether.enhancedLocalRepository.split')) {
    extraFlags.push('-Daether.enhancedLocalRepository.split=true');
    extraFlags.push('-Daether.enhancedLocalRepository.splitLocal=true');
    extraFlags.push('-Daether.enhancedLocalRepository.splitRemote=true');
    extraFlags.push('-Daether.enhancedLocalRepository.splitRemoteRepository=true');
  }

  // Only skip non-test style/report plugins on intermediate OODA trials — NEVER skip tests (GR-003)!
  if (skipQualityPlugins) {
    extraFlags.push(
      '-Dcheckstyle.skip=true',
      '-Dspotbugs.skip=true',
      '-Dpmd.skip=true',
      '-Djacoco.skip=true',
      '-Dmaven.javadoc.skip=true'
    );
  }

  // Surefire JVM fork reuse cuts Spring Boot / JUnit startup overhead 2-5x without weakening assertions.
  // Enforce hierarchical thread budget: reactorThreads * forkCount <= budget!
  // On multi-module reactors running `-T <budget>`, keep `-DforkCount=1` so parallel modules never multiply
  // into `budget * 4` concurrent test JVMs (preventing CPU thrashing & OOMs on 400+ repo fleets!).
  const forkReuseEnabled = reuseForks && env?.FOSS_MAVEN_DISABLE_FORK_REUSE !== '1';
  const willUseParallelReactor =
    isMultiModule &&
    !isDepTree &&
    !isMvnd &&
    !args.includes('-T') &&
    !args.some((a) => String(a).startsWith('-T'));
  if (forkReuseEnabled && isTestGoal && !hasFlag('reuseForks')) {
    extraFlags.push('-DreuseForks=true');
    if (budget > 1 && !hasFlag('forkCount')) {
      const effectiveForkCount = willUseParallelReactor ? 1 : Math.min(budget, 4);
      if (effectiveForkCount > 1) {
        extraFlags.push(`-DforkCount=${effectiveForkCount}`);
      } else if (willUseParallelReactor) {
        extraFlags.push('-DforkCount=1');
      }
    }
  }

  // Parallel multi-module reactor bounded by hierarchical thread budget (NEVER on dependency:tree!)
  if (willUseParallelReactor) {
    extraFlags.push('-T', String(budget));
  }

  // Short-lived Maven driver JVM startup tuning: TieredStopAtLevel=1 skips C2 JIT warmup
  const extraEnv = {};
  if (!isMvnd && env?.FOSS_MAVEN_DISABLE_C1_JIT !== '1') {
    const existingOpts = String(env?.MAVEN_OPTS || '').trim();
    if (!/TieredStopAtLevel/i.test(existingOpts)) {
      extraEnv.MAVEN_OPTS = `${existingOpts ? `${existingOpts} ` : ''}-XX:+TieredCompilation -XX:TieredStopAtLevel=1`;
    }
  }

  return {
    extraFlags,
    extraEnv,
    lockFactory,
    threadBudget: budget,
    offline: Boolean(offline)
  };
}

/**
 * Principle #15 Node / TypeScript acceleration helper:
 *  - Exports built-in V8 `NODE_COMPILE_CACHE` in fast scratch directory
 *  - Adds hierarchical `--maxWorkers=<budget>` to Vitest / Jest invocations
 *  - Detects `tsgo` (TypeScript 7 native Go compiler) availability
 */
export function buildNodeAcceleration({
  testScript = '',
  activeWorkers = 1,
  effectiveCores = null,
  scratchDir = null,
  env = process.env,
  pathProbe = hasExecutableOnPath
} = {}) {
  const budget = computePerWorkerThreadBudget({ activeWorkers, effectiveCores });
  const extraEnv = {
    npm_config_audit: 'false',
    npm_config_fund: 'false',
    npm_config_prefer_offline: 'true',
    npm_config_fetch_retries: '1',
    npm_config_fetch_timeout: '30000'
  };

  if (!env?.NODE_COMPILE_CACHE && env?.FOSS_DISABLE_NODE_COMPILE_CACHE !== '1') {
    const cacheBase = scratchDir || env?.FOSS_SCRATCH_DIR || os.tmpdir();
    extraEnv.NODE_COMPILE_CACHE = path.join(cacheBase, 'foss-node-compile-cache');
  }

  const scriptStr = String(testScript || '');
  let testArgs = ['test'];
  if (/\bvitest\b/i.test(scriptStr)) {
    testArgs = ['test', '--', '--run'];
    if (!/--maxWorkers/i.test(scriptStr)) {
      testArgs.push(`--maxWorkers=${budget}`);
    }
  } else if (/\bjest\b/i.test(scriptStr)) {
    testArgs = ['test', '--'];
    if (!/--maxWorkers/i.test(scriptStr)) {
      testArgs.push(`--maxWorkers=${budget}`);
    }
    if (!/--cache\b/i.test(scriptStr)) {
      testArgs.push('--cache');
    }
  }

  return {
    extraEnv,
    testArgs,
    threadBudget: budget,
    tsgoAvailable: Boolean(pathProbe('tsgo'))
  };
}

/**
 * Principle #15 Python (`uv` + `pytest-xdist`) acceleration helper:
 *  - Auto-detects `uv` (10-100x faster Rust package installer)
 *  - Auto-detects `pytest-xdist` inside repo `.venv` (or `FOSS_PYTEST_XDIST=1`) to append
 *    `-n <budget> --dist=worksteal` safely when `budget > 1`
 */
export function buildPythonAcceleration({
  repoDir = null,
  activeWorkers = 1,
  effectiveCores = null,
  failFast = false,
  offline = false,
  env = process.env,
  pathProbe = hasExecutableOnPath,
  xdistProbe = null
} = {}) {
  const budget = computePerWorkerThreadBudget({ activeWorkers, effectiveCores });
  const uvAvailable = Boolean(pathProbe('uv'));

  let xdistAvailable = env?.FOSS_PYTEST_XDIST === '1';
  if (!xdistAvailable && typeof xdistProbe === 'function') {
    xdistAvailable = Boolean(xdistProbe());
  } else if (!xdistAvailable && repoDir && env?.FOSS_PYTEST_XDIST !== '0') {
    // Fast zero-spawn check inside repo `.venv` site-packages for xdist plugin
    const candidates = [
      path.join(repoDir, '.venv', 'Lib', 'site-packages', 'xdist'),
      path.join(repoDir, 'venv', 'Lib', 'site-packages', 'xdist')
    ];
    for (const c of candidates) {
      if (fs.existsSync(c)) {
        xdistAvailable = true;
        break;
      }
    }
    if (!xdistAvailable) {
      const posixLib = path.join(repoDir, '.venv', 'lib');
      if (fs.existsSync(posixLib)) {
        try {
          for (const pyVer of fs.readdirSync(posixLib)) {
            if (fs.existsSync(path.join(posixLib, pyVer, 'site-packages', 'xdist'))) {
              xdistAvailable = true;
              break;
            }
          }
        } catch {
          // ignore
        }
      }
    }
  }

  const pytestArgs = ['-q'];
  if (failFast) pytestArgs.push('-x');
  if (xdistAvailable && budget > 1) {
    pytestArgs.push('-n', String(budget), '--dist=worksteal');
  }

  const syncCommand = uvAvailable
    ? `uv pip install${offline ? ' --offline' : ''} -r requirements.txt`
    : `pip install --prefer-binary --no-input --disable-pip-version-check -r requirements.txt`;

  return {
    uvAvailable,
    xdistAvailable,
    pytestArgs,
    syncCommand,
    threadBudget: budget,
    extraEnv: {
      PIP_DISABLE_PIP_VERSION_CHECK: '1',
      PIP_NO_INPUT: '1'
    }
  };
}

/**
 * Principle #15 .NET 9 / 10 acceleration helper:
 *  - Decoupled `--no-restore` / `--no-build`, MSBuild `-m:<budget>`, telemetry opt-out
 *  - Detects `.NET 10` Microsoft Testing Platform (MTP) via `global.json` & `packages.lock.json`
 *  - Optional ephemeral CI isolation (`/p:UseSharedCompilation=false /nr:false`)
 */
export function buildDotnetAcceleration({
  repoDir = null,
  activeWorkers = 1,
  effectiveCores = null,
  noRestore = false,
  noBuild = false,
  ephemeralCi = false,
  filter = null,
  env = process.env
} = {}) {
  const budget = computePerWorkerThreadBudget({ activeWorkers, effectiveCores });
  const args = ['test', '--nologo', '--verbosity', 'minimal', `-m:${budget}`];
  if (noRestore) args.push('--no-restore');
  if (noBuild) args.push('--no-build');
  if (ephemeralCi) {
    args.push('/p:UseSharedCompilation=false', '/nr:false');
  }
  if (filter) args.push('--filter', String(filter));

  let usesMtp = false;
  let hasLockFile = false;
  if (repoDir) {
    hasLockFile = fs.existsSync(path.join(repoDir, 'packages.lock.json'));
    const gjPath = path.join(repoDir, 'global.json');
    if (fs.existsSync(gjPath)) {
      try {
        const gj = JSON.parse(fs.readFileSync(gjPath, 'utf8'));
        usesMtp = /Microsoft\.Testing\.Platform/i.test(String(gj?.test?.runner || ''));
      } catch {
        // ignore invalid global.json
      }
    }
  }

  return {
    args,
    restoreArgs: ['restore', ...(hasLockFile ? ['--locked-mode'] : []), '-v', 'm'],
    buildArgs: ['build', `-m:${budget}`, '--no-restore', '--nologo', ...(ephemeralCi ? ['/p:UseSharedCompilation=false', '/nr:false'] : [])],
    usesMtp,
    hasLockFile,
    threadBudget: budget,
    extraEnv: {
      DOTNET_CLI_TELEMETRY_OPTOUT: '1',
      DOTNET_NOLOGO: '1',
      DOTNET_SKIP_FIRST_TIME_EXPERIENCE: '1',
      ...(env?.NUGET_PACKAGES ? { NUGET_PACKAGES: env.NUGET_PACKAGES } : {})
    }
  };
}

/**
 * Principle #15 generic toolchain accelerator for Gradle, Go, Rust, Ruby, and PHP.
 * Automatically injects safe flags & environment optimizations while asserting ZERO GR-003 violations.
 */
export function buildGenericToolchainAcceleration({
  ecosystem,
  cmdLine,
  repoDir = null,
  activeWorkers = 1,
  effectiveCores = null,
  offline = false,
  ephemeralCi = false,
  env = process.env,
  platform = process.platform,
  pathProbe = hasExecutableOnPath
} = {}) {
  const eco = String(ecosystem || '').toLowerCase();
  const budget = computePerWorkerThreadBudget({ activeWorkers, effectiveCores });
  let nextCmd = String(cmdLine || '').trim();
  const extraEnv = { DOTNET_CLI_TELEMETRY_OPTOUT: '1' };
  const applied = [];

  if (eco === 'java-gradle' && /\bgradlew?(?:\.bat)?\b/i.test(nextCmd)) {
    const flags = [];
    if (!/--build-cache\b/i.test(nextCmd)) flags.push('--build-cache');
    if (!/--parallel\b/i.test(nextCmd)) flags.push('--parallel');
    if (!/--max-workers\b/i.test(nextCmd)) flags.push(`--max-workers=${budget}`);
    if (env?.FOSS_GRADLE_NO_CONFIG_CACHE !== '1' && !/--(?:no-)?configuration-cache\b/i.test(nextCmd)) {
      flags.push('--configuration-cache');
    }
    if (offline && !/--offline\b/i.test(nextCmd)) flags.push('--offline');
    if (ephemeralCi && !/--no-daemon\b/i.test(nextCmd)) flags.push('--no-daemon');
    if (flags.length > 0) {
      nextCmd = `${nextCmd} ${flags.join(' ')}`;
      applied.push(...flags);
    }
  } else if (eco === 'go-mod' && /\bgo\s+test\b/i.test(nextCmd)) {
    extraEnv.GOMAXPROCS = String(budget);
    applied.push(`GOMAXPROCS=${budget}`);
    if (!/\s-p\s+\d+/.test(nextCmd)) {
      nextCmd = nextCmd.replace(/\bgo\s+test\b/i, `go test -p ${budget} -parallel ${budget}`);
      applied.push(`-p ${budget}`, `-parallel ${budget}`);
    }
  } else if (eco === 'rust-cargo' && /\bcargo\s+(?:test|check|build)\b/i.test(nextCmd)) {
    extraEnv.CARGO_BUILD_JOBS = String(budget);
    extraEnv.CARGO_REGISTRIES_CRATES_IO_PROTOCOL = 'sparse';
    const hasSccache = Boolean(pathProbe('sccache'));
    if (hasSccache && !env?.RUSTC_WRAPPER) {
      extraEnv.RUSTC_WRAPPER = 'sccache';
      // Critical SOTA rule: CARGO_INCREMENTAL=1 breaks sccache sharing -> force 0 with sccache!
      extraEnv.CARGO_INCREMENTAL = '0';
      applied.push('RUSTC_WRAPPER=sccache', 'CARGO_INCREMENTAL=0');
    }
    const linker =
      platform === 'linux' && pathProbe('mold')
        ? 'mold'
        : pathProbe('lld') || pathProbe('ld.lld')
          ? 'lld'
          : null;
    if (linker && !String(env?.RUSTFLAGS || '').includes('fuse-ld=')) {
      const existing = String(env?.RUSTFLAGS || '').trim();
      extraEnv.RUSTFLAGS = `${existing ? `${existing} ` : ''}-C link-arg=-fuse-ld=${linker}`;
      applied.push(`linker=${linker}`);
    }
    const hasNextest = /\bcargo\s+test\b/i.test(nextCmd) && Boolean(pathProbe('cargo-nextest'));
    if (hasNextest) {
      nextCmd = nextCmd.replace(/\bcargo\s+test\b/i, `cargo nextest run -j ${budget}`);
      applied.push('cargo-nextest');
    } else if (!/\s-j\s+\d+/.test(nextCmd)) {
      nextCmd = `${nextCmd} -j ${budget}`;
      applied.push(`-j ${budget}`);
    }
    if (offline && !/--offline\b/i.test(nextCmd)) {
      nextCmd = `${nextCmd} --offline`;
      applied.push('--offline');
    }
    if (repoDir && fs.existsSync(path.join(repoDir, 'Cargo.lock')) && !/--locked\b/i.test(nextCmd)) {
      nextCmd = `${nextCmd} --locked`;
      applied.push('--locked');
    }
  } else if (eco === 'ruby-bundler') {
    if (env?.RUBY_YJIT_ENABLE == null) {
      extraEnv.RUBY_YJIT_ENABLE = '1';
      applied.push('RUBY_YJIT_ENABLE=1');
    }
  } else if (eco === 'php-composer') {
    extraEnv.COMPOSER_MEMORY_LIMIT = '-1';
    const hasParatest = repoDir && fs.existsSync(path.join(repoDir, 'vendor', 'bin', 'paratest'));
    if (hasParatest && /vendor[\\/]bin[\\/]phpunit\b/i.test(nextCmd)) {
      nextCmd = nextCmd.replace(/vendor[\\/]bin[\\/]phpunit\b/i, `vendor/bin/paratest -p ${budget}`);
      applied.push(`paratest -p ${budget}`);
    }
  }

  // Hard GR-003 self-check: accelerated command MUST NEVER contain any forbidden test-skip flag!
  if (FORBIDDEN_GR003_RE.test(nextCmd)) {
    throw new Error(`GR-003 invariant violation: build accelerator produced forbidden test-skip flag in "${nextCmd}"`);
  }

  return {
    cmdLine: nextCmd,
    extraEnv,
    applied,
    threadBudget: budget
  };
}

function xmlEscape(val) {
  return String(val || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

/**
 * Contention-Free Multi-Nexus Build Overlay (`buildMultiNexusBuildOverlay`):
 * Synthesizes scoped per-subprocess build routing across MULTIPLE internal Nexus / Artifactory sources
 * ordered **winning-registry-first -> fastest-healthy-first** WITHOUT mutating `~/.m2/settings.xml`,
 * `~/.npmrc`, `~/.config/pip/pip.conf`, or tracked repo manifests!
 *
 * Strictly honors Tier-1 User Instruction precedence (`userMavenSettingsPath` or explicit `-s` ALWAYS wins!).
 */
export function buildMultiNexusBuildOverlay({
  ecosystem,
  repoDir = null,
  internalNexusUrls = [],
  winningRegistryUrls = [],
  scopedNpmRegistries = null,
  userMavenSettingsPath = null,
  existingMavenArgs = [],
  stateDir = null
} = {}) {
  const eco = String(ecosystem || '').toLowerCase();
  const cleanInternal = (urls) =>
    Array.from(
      new Set(
        (urls || [])
          .map((u) => String(u || '').trim().replace(/\/+$/, ''))
          .filter((u) => u && /^https?:\/\//i.test(u) && !isPublicRegistryUrl(u))
      )
    );

  const ranked = filterAndRankRegistriesForEcosystem(cleanInternal(internalNexusUrls), eco);
  const winners = filterAndRankRegistriesForEcosystem(cleanInternal(winningRegistryUrls), eco);
  const orderedRegistries = Array.from(new Set([...winners, ...ranked]));
  const effectiveScopedNpm =
    eco === 'node-npm'
      ? {
          ...(repoDir ? extractScopedNpmRegistries({ repoDir }) : {}),
          ...(scopedNpmRegistries && typeof scopedNpmRegistries === 'object' ? scopedNpmRegistries : {})
        }
      : {};

  if (orderedRegistries.length === 0 && Object.keys(effectiveScopedNpm).length === 0) {
    return {
      applied: false,
      ecosystem: eco,
      orderedRegistries: [],
      scopedNpmRegistries: {},
      extraEnv: {},
      extraMavenArgs: [],
      extraGradleArgs: [],
      extraDotnetArgs: [],
      ephemeralConfigPath: null,
      reason: 'No internal multi-Nexus URLs supplied.'
    };
  }

  const extraEnv = {};
  const extraMavenArgs = [];
  const extraGradleArgs = [];
  const extraDotnetArgs = [];
  let ephemeralConfigPath = null;
  let mergedUserSettings = false;
  const resolvedStateDir = stateDir || (repoDir ? path.join(path.resolve(repoDir), '.foss-remediator') : null);

  if (eco === 'java-maven') {
    let resolvedUserSettingsPath = userMavenSettingsPath || null;
    if (!resolvedUserSettingsPath && Array.isArray(existingMavenArgs)) {
      for (let i = 0; i < existingMavenArgs.length; i++) {
        const a = String(existingMavenArgs[i] || '');
        if ((a === '-s' || a === '--settings') && existingMavenArgs[i + 1]) {
          resolvedUserSettingsPath = String(existingMavenArgs[i + 1]);
          break;
        }
        if (a.startsWith('--settings=')) {
          resolvedUserSettingsPath = a.slice('--settings='.length);
          break;
        }
      }
    }
    const hasExplicitUserSettings = Boolean(resolvedUserSettingsPath);
    if (orderedRegistries.length >= 2) {
      // Split remote artifacts by remote repo ID so multi-Nexus concurrent builds have 0 `_remote.repositories` clashes!
      extraMavenArgs.push('-Daether.enhancedLocalRepository.splitRemoteRepository=true');
    }
    const buildMavenRepoBlock = (urls, idPrefix) =>
      urls
        .map((url, idx) => {
          const id = `${idPrefix}-${idx + 1}`;
          const allowSnapshots = /snapshot|internal|corp|private|group|public/i.test(url);
          return [
            '        <repository>',
            `          <id>${id}</id>`,
            `          <url>${xmlEscape(url)}</url>`,
            '          <releases><enabled>true</enabled><updatePolicy>never</updatePolicy></releases>',
            `          <snapshots><enabled>${allowSnapshots ? 'true' : 'false'}</enabled><updatePolicy>daily</updatePolicy></snapshots>`,
            '        </repository>'
          ].join('\n');
        })
        .join('\n');
    const buildMavenPluginRepoBlock = (urls, idPrefix) =>
      urls
        .map((url, idx) => {
          const id = `${idPrefix}-plugin-${idx + 1}`;
          const allowSnapshots = /snapshot|internal|corp|private|group|public/i.test(url);
          return [
            '        <pluginRepository>',
            `          <id>${id}</id>`,
            `          <url>${xmlEscape(url)}</url>`,
            '          <releases><enabled>true</enabled><updatePolicy>never</updatePolicy></releases>',
            `          <snapshots><enabled>${allowSnapshots ? 'true' : 'false'}</enabled><updatePolicy>daily</updatePolicy></snapshots>`,
            '        </pluginRepository>'
          ].join('\n');
        })
        .join('\n');

    if (!hasExplicitUserSettings && resolvedStateDir) {
      fs.mkdirSync(resolvedStateDir, { recursive: true });
      ephemeralConfigPath = path.join(resolvedStateDir, 'multi-nexus-settings.xml');
      const settingsXml = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<settings xmlns="http://maven.apache.org/SETTINGS/1.0.0">',
        '  <profiles>',
        '    <profile>',
        '      <id>foss-multi-nexus-ordered</id>',
        '      <repositories>',
        buildMavenRepoBlock(orderedRegistries, 'foss-internal-nexus'),
        '      </repositories>',
        '      <pluginRepositories>',
        buildMavenPluginRepoBlock(orderedRegistries, 'foss-internal-nexus'),
        '      </pluginRepositories>',
        '    </profile>',
        '  </profiles>',
        '  <activeProfiles>',
        '    <activeProfile>foss-multi-nexus-ordered</activeProfile>',
        '  </activeProfiles>',
        '</settings>',
        ''
      ].join('\n');
      fs.writeFileSync(ephemeralConfigPath, settingsXml, 'utf8');
      extraMavenArgs.push('-s', ephemeralConfigPath);
    } else if (hasExplicitUserSettings && resolvedStateDir && fs.existsSync(resolvedUserSettingsPath)) {
      // Honor Tier-1 user settings.xml (preserving <servers>, <mirrors>, <proxies>, <profiles>),
      // AND if additional internal Nexus URLs are missing from that single settings.xml, synthesize
      // an ephemeral merged settings file so multi-Nexus module installation NEVER fails on missing sources!
      try {
        const userXml = fs.readFileSync(resolvedUserSettingsPath, 'utf8');
        const userXmlLower = userXml.toLowerCase();
        const missingInternalUrls = orderedRegistries.filter((u) => !userXmlLower.includes(u.toLowerCase()));
        if (missingInternalUrls.length > 0 && /<\/settings>/i.test(userXml)) {
          fs.mkdirSync(resolvedStateDir, { recursive: true });
          ephemeralConfigPath = path.join(resolvedStateDir, 'multi-nexus-merged-settings.xml');
          const extraProfileXml = [
            '    <profile>',
            '      <id>foss-multi-nexus-supplemental</id>',
            '      <repositories>',
            buildMavenRepoBlock(missingInternalUrls, 'foss-supplemental-nexus'),
            '      </repositories>',
            '      <pluginRepositories>',
            buildMavenPluginRepoBlock(missingInternalUrls, 'foss-supplemental-nexus'),
            '      </pluginRepositories>',
            '    </profile>'
          ].join('\n');
          let mergedXml = userXml;
          if (/<\/profiles>/i.test(mergedXml)) {
            mergedXml = mergedXml.replace(/<\/profiles>/i, `${extraProfileXml}\n  </profiles>`);
          } else {
            mergedXml = mergedXml.replace(/<\/settings>/i, `  <profiles>\n${extraProfileXml}\n  </profiles>\n</settings>`);
          }
          if (/<\/activeProfiles>/i.test(mergedXml)) {
            mergedXml = mergedXml.replace(
              /<\/activeProfiles>/i,
              '    <activeProfile>foss-multi-nexus-supplemental</activeProfile>\n  </activeProfiles>'
            );
          } else {
            mergedXml = mergedXml.replace(
              /<\/settings>/i,
              '  <activeProfiles>\n    <activeProfile>foss-multi-nexus-supplemental</activeProfile>\n  </activeProfiles>\n</settings>'
            );
          }
          fs.writeFileSync(ephemeralConfigPath, mergedXml, 'utf8');
          extraMavenArgs.push('-s', ephemeralConfigPath);
          mergedUserSettings = true;
        }
      } catch {
        // fail safe: keep user's original -s path untouched
      }
    }
  } else if (eco === 'java-gradle') {
    if (resolvedStateDir) {
      fs.mkdirSync(resolvedStateDir, { recursive: true });
      ephemeralConfigPath = path.join(resolvedStateDir, 'multi-nexus-init.gradle');
      const repoEntries = orderedRegistries
        .map((url) => `      maven { url = "${url.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}" }`)
        .join('\n');
      const initGradle = [
        '// Auto-generated contention-free multi-Nexus init script (zero repo/home mutation)',
        'allprojects {',
        '  repositories {',
        repoEntries,
        '  }',
        '}',
        'settingsEvaluated { settings ->',
        '  settings.pluginManagement {',
        '    repositories {',
        repoEntries,
        '    }',
        '  }',
        '}',
        ''
      ].join('\n');
      fs.writeFileSync(ephemeralConfigPath, initGradle, 'utf8');
      extraGradleArgs.push('--init-script', ephemeralConfigPath);
    }
  } else if (eco === 'python-pip') {
    const primary = orderedRegistries[0];
    const extras = orderedRegistries.slice(1);
    extraEnv.PIP_INDEX_URL = primary;
    extraEnv.UV_INDEX_URL = primary;
    const trustedHosts = Array.from(
      new Set(
        orderedRegistries
          .map((u) => {
            try {
              return new URL(u).hostname;
            } catch {
              return null;
            }
          })
          .filter(Boolean)
      )
    );
    if (trustedHosts.length > 0) {
      extraEnv.PIP_TRUSTED_HOST = trustedHosts.join(' ');
    }
    if (extras.length > 0) {
      extraEnv.PIP_EXTRA_INDEX_URL = extras.join(' ');
      extraEnv.UV_EXTRA_INDEX_URL = extras.join(' ');
      // Critical for multi-Nexus Python module installation with uv: search ALL configured internal indexes!
      extraEnv.UV_INDEX_STRATEGY = 'unsafe-best-match';
    }
  } else if (eco === 'node-npm') {
    if (orderedRegistries[0]) {
      extraEnv.npm_config_registry = orderedRegistries[0];
      extraEnv.YARN_NPM_REGISTRY_SERVER = orderedRegistries[0];
    }
    extraEnv.npm_config_prefer_offline = 'true';
    extraEnv.npm_config_fetch_retries = '1';
    const scopedEntries = Object.entries(effectiveScopedNpm);
    // Emit ephemeral .npmrc preserving ALL scoped `@scope:registry=` internal module registries
    // so multi-Nexus npm/pnpm/yarn installs NEVER lose secondary internal scoped registries!
    if (resolvedStateDir && (scopedEntries.length > 0 || orderedRegistries.length >= 2)) {
      fs.mkdirSync(resolvedStateDir, { recursive: true });
      ephemeralConfigPath = path.join(resolvedStateDir, 'multi-nexus.npmrc');
      const npmrcLines = [
        '# Auto-generated multi-Nexus ephemeral npmrc (URLs only, zero repo/home mutation)',
        ...(orderedRegistries[0] ? [`registry=${orderedRegistries[0]}`] : []),
        ...scopedEntries.map(([scope, url]) => `${scope}:registry=${url}`),
        'prefer-offline=true',
        'fetch-retries=1',
        ''
      ];
      fs.writeFileSync(ephemeralConfigPath, npmrcLines.join('\n'), 'utf8');
      extraEnv.NPM_CONFIG_USERCONFIG = ephemeralConfigPath;
      extraEnv.npm_config_userconfig = ephemeralConfigPath;
    }
  } else if (eco === 'go-mod') {
    // Comma-separated internal mirror fallback chain terminated with `,off` (zero silent public escape!)
    extraEnv.GOPROXY = `${orderedRegistries.join(',')},off`;
  } else if (eco === 'dotnet-nuget') {
    if (resolvedStateDir) {
      fs.mkdirSync(resolvedStateDir, { recursive: true });
      ephemeralConfigPath = path.join(resolvedStateDir, 'multi-nexus-nuget.config');
      const srcs = orderedRegistries
        .map((url, idx) => `    <add key="foss-internal-nuget-${idx + 1}" value="${xmlEscape(url)}" />`)
        .join('\n');
      const nugetXml = [
        '<?xml version="1.0" encoding="utf-8"?>',
        '<configuration>',
        '  <packageSources>',
        '    <clear />',
        srcs,
        '  </packageSources>',
        '</configuration>',
        ''
      ].join('\n');
      fs.writeFileSync(ephemeralConfigPath, nugetXml, 'utf8');
      extraDotnetArgs.push('--configfile', ephemeralConfigPath);
    }
  } else if (eco === 'ruby-bundler') {
    if (orderedRegistries[0]) {
      extraEnv['BUNDLE_MIRROR__HTTPS://RUBYGEMS.ORG'] = orderedRegistries[0];
    }
  }

  return {
    applied: true,
    ecosystem: eco,
    orderedRegistries,
    scopedNpmRegistries: effectiveScopedNpm,
    primaryRegistryUrl: orderedRegistries[0] || Object.values(effectiveScopedNpm)[0] || null,
    mergedUserSettings,
    extraEnv,
    extraMavenArgs,
    extraGradleArgs,
    extraDotnetArgs,
    ephemeralConfigPath,
    reason: `Scoped multi-Nexus overlay ordered winning-first -> fastest-healthy-first across ${orderedRegistries.length} internal registry(ies)${Object.keys(effectiveScopedNpm).length > 0 ? ` + ${Object.keys(effectiveScopedNpm).length} scoped npm registry(ies)` : ''}${mergedUserSettings ? ' (merged with Tier-1 user settings.xml)' : ''}.`
  };
}
