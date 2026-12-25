import fs from 'node:fs';
import path from 'node:path';
import { compactToolOutput } from '../../harness/lib/aci-logger.mjs';
import { buildNodeAcceleration } from '../../harness/lib/build-accelerator.mjs';
import { resolveAdaptiveBuildTimeoutMs, spawnAsync } from '../../harness/lib/exec-async.mjs';
import { FAST_FAIL_BUILD_ABORT_RE } from '../../harness/lib/nexus-quarantine.mjs';
import { getStateDir, normalizeRelPath } from '../../harness/lib/state-machine.mjs';

const NODE_IGNORE_DIRS = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  '.next',
  '.nuxt',
  '.turbo',
  '.svelte-kit',
  '.cache',
  'out',
  '.foss-remediator',
  '.opencode',
  'coverage'
]);

function walkCode(dir, acc = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (NODE_IGNORE_DIRS.has(entry.name)) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walkCode(full, acc);
    else if (/\.(ts|tsx|js|jsx|mjs|cjs|mts|cts)$/.test(entry.name)) acc.push(full);
  }
  return acc;
}

function stripJsComments(source) {
  const noBlocks = source.replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\r\n]/g, ' '));
  return noBlocks.replace(/(["'`])(?:\\.|(?!\1).)*\1|\/\/[^\r\n]*/g, (m, q) => (q ? m : ''));
}

function formatDigestText(digest) {
  if (!digest) return '';
  const lines = digest.errorHighlights?.length ? digest.errorHighlights : digest.summaryLines || [];
  return lines.join('\n');
}

function resolveNodePkgManager(repoDir) {
  const isWin = process.platform === 'win32';
  if (fs.existsSync(path.join(repoDir, 'pnpm-lock.yaml'))) {
    return { bin: isWin ? 'pnpm.cmd' : 'pnpm', isWinCmd: isWin };
  }
  return { bin: isWin ? 'npm.cmd' : 'npm', isWinCmd: isWin };
}

async function runNpm(repoDir, args, { phase = 'npm', env = {}, runtimeEnv = null, activeWorkers = 1, signal = null, timeoutMs = null } = {}) {
  const adaptive = resolveAdaptiveBuildTimeoutMs({ ecosystem: 'node-npm', phase: 'build', requestedTimeoutMs: timeoutMs });
  const { bin, isWinCmd } = resolveNodePkgManager(repoDir);
  const accel = buildNodeAcceleration({ activeWorkers });
  const mergedEnv = {
    ...accel.extraEnv,
    ...process.env,
    ...(runtimeEnv || {}),
    ...env
  };
  const spawnOpts = {
    cwd: repoDir,
    env: mergedEnv,
    maxBuffer: 15 * 1024 * 1024,
    signal,
    timeoutMs: adaptive.timeoutMs,
    idleTimeoutMs: adaptive.idleTimeoutMs,
    maxTimeoutMs: adaptive.maxTimeoutMs,
    abortOnOutputPattern: FAST_FAIL_BUILD_ABORT_RE
  };
  const res = isWinCmd
    ? await spawnAsync('cmd.exe', ['/d', '/c', bin, ...args], spawnOpts)
    : await spawnAsync(bin, args, spawnOpts);

  const digest = compactToolOutput({
    logDir: path.join(getStateDir(repoDir), 'logs'),
    phase,
    rawStdout: res.stdout || '',
    rawStderr: res.stderr || '',
    exitCode: res.status ?? 1
  });
  return {
    exitCode: res.status ?? 1,
    stdout: res.stdout || '',
    stderr: res.stderr || '',
    timedOut: Boolean(res.timedOut),
    earlyAborted: Boolean(res.earlyAborted),
    digest,
    compactText: formatDigestText(digest)
  };
}

export async function detect(repoDir) {
  const pkg = path.join(repoDir, 'package.json');
  if (!fs.existsSync(pkg)) return { matched: false, confidence: 0, buildTool: null, manifests: [] };
  const buildTool = fs.existsSync(path.join(repoDir, 'pnpm-lock.yaml')) ? 'pnpm' : 'npm';
  return { matched: true, confidence: 0.95, buildTool, manifests: ['package.json'] };
}

function parsePnpmLockVersions(rawYaml) {
  const locked = new Map();
  // Match pnpm v6-v9 package headers like `  /lodash@4.17.21:` or `  'lodash@4.17.21':` or `  '@scope/pkg@1.2.3':`
  for (const m of String(rawYaml || '').matchAll(/^\s{2,4}['"]?\/?(@?[a-zA-Z0-9._-]+(?:\/[a-zA-Z0-9._-]+)?)[@/]([0-9]+\.[0-9]+\.[0-9]+[^:'"(\s]*)['"]?(?:\([^)]*\))?:/gm)) {
    const name = m[1];
    const ver = m[2];
    if (name && ver && !locked.has(name)) locked.set(name, ver);
  }
  return locked;
}

function parseYarnLockVersions(rawLock) {
  const locked = new Map();
  const blocks = String(rawLock || '').split(/\r?\n\r?\n/);
  for (const block of blocks) {
    const nameM = block.match(/^['"]?(@?[a-zA-Z0-9._-]+(?:\/[a-zA-Z0-9._-]+)?)@/m);
    const verM = block.match(/^\s+version(?:\s+|:\s*)["']?([^"'\s]+)["']?/m);
    if (nameM && verM && !locked.has(nameM[1])) {
      locked.set(nameM[1], verM[1]);
    }
  }
  return locked;
}

function repoHasExploitProofTests(repoDir) {
  const files = walkCode(repoDir);
  for (const f of files) {
    const rel = normalizeRelPath(path.relative(repoDir, f));
    if (!/(^|\/)(__tests__|tests?)\//i.test(rel) && !/(test|spec)\.(ts|tsx|js|jsx|mjs|cjs)$/i.test(rel)) continue;
    try {
      const txt = fs.readFileSync(f, 'utf8');
      if (/FOSS_VERIFY_EXPLOITS|FOSS_VERIFY_REMOVED/i.test(txt)) return true;
    } catch {
      // ignore
    }
  }
  return false;
}

export async function inventory(repoDir) {
  const pkgPath = path.join(repoDir, 'package.json');
  const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
  const lockPath = path.join(repoDir, 'package-lock.json');
  const pnpmLockPath = path.join(repoDir, 'pnpm-lock.yaml');
  const yarnLockPath = path.join(repoDir, 'yarn.lock');

  const lockPackages = fs.existsSync(lockPath)
    ? JSON.parse(fs.readFileSync(lockPath, 'utf8')).packages || {}
    : {};
  const pnpmLocked = fs.existsSync(pnpmLockPath)
    ? parsePnpmLockVersions(fs.readFileSync(pnpmLockPath, 'utf8'))
    : new Map();
  const yarnLocked = fs.existsSync(yarnLockPath)
    ? parseYarnLockVersions(fs.readFileSync(yarnLockPath, 'utf8'))
    : new Map();

  const components = [];
  const seenCompNames = new Set();
  const coConsumers = {};
  const coConsumerSets = {};

  for (const [scope, deps] of [
    ['runtime', pkg.dependencies || {}],
    ['dev', pkg.devDependencies || {}],
    ['override', pkg.overrides || {}],
    ['override', pkg.pnpm?.overrides || {}]
  ]) {
    for (const [name, rawVer] of Object.entries(deps)) {
      const lockedVer =
        scope === 'override'
          ? null
          : lockPackages[`node_modules/${name}`]?.version || pnpmLocked.get(name) || yarnLocked.get(name) || null;
      const version = lockedVer || String(rawVer).replace(/^[\^~>=<\s]+/, '');
      if (!seenCompNames.has(name)) {
        seenCompNames.add(name);
        components.push({
          group: null,
          name,
          version,
          scope,
          direct: scope !== 'override',
          purl: `pkg:npm/${name}@${version}`
        });
      }
    }
  }

  // Also include transitive locked packages from pnpm-lock.yaml / yarn.lock
  for (const [name, version] of [...pnpmLocked.entries(), ...yarnLocked.entries()]) {
    if (!seenCompNames.has(name)) {
      seenCompNames.add(name);
      components.push({
        group: null,
        name,
        version,
        scope: 'transitive',
        direct: false,
        purl: `pkg:npm/${name}@${version}`
      });
    }
  }

  // Record transitive co-consumers from package-lock.json when available
  for (const [pkgPathKey, meta] of Object.entries(lockPackages)) {
    if (!pkgPathKey || pkgPathKey === '') continue;
    const parentName = pkgPathKey.replace(/^node_modules\//, '');
    for (const depName of Object.keys(meta.dependencies || {})) {
      if (!coConsumerSets[depName]) coConsumerSets[depName] = new Set();
      coConsumerSets[depName].add(parentName);
    }
  }
  for (const [depName, set] of Object.entries(coConsumerSets)) {
    coConsumers[depName] = Array.from(set);
  }

  const resolutionSource = fs.existsSync(lockPath)
    ? 'package-lock.json'
    : fs.existsSync(pnpmLockPath)
      ? 'pnpm-lock.yaml'
      : fs.existsSync(yarnLockPath)
        ? 'yarn.lock'
        : 'package-json-static';

  return {
    format: 'cyclonedx-1.5',
    resolutionSource,
    components,
    coConsumers
  };
}

export async function reachability(repoDir, finding, { coConsumers = {}, scanContext = null } = {}) {
  const files = scanContext
    ? scanContext.getOrCompute('__node_npm_reach_files__', () => walkCode(repoDir))
    : walkCode(repoDir);
  const prefixes = (finding.importPrefixes?.length ? finding.importPrefixes : [finding.packageKey]).filter(Boolean);
  if (prefixes.length === 0) {
    return {
      status: 'POTENTIALLY_REACHABLE',
      confidence: 0.4,
      packageReferenceCount: 0,
      symbolMatchCount: 0,
      reflectionHitCount: 0,
      transitiveDependents: (coConsumers[finding.packageKey] || []).length,
      transitiveParents: coConsumers[finding.packageKey] || [],
      failClosedReason: 'No importPrefixes or packageKey available',
      evidence: []
    };
  }
  const symRes = (finding.vulnerableSymbols || []).map((s) => new RegExp(s));
  const refRes = (finding.reflectionSinks || []).map((s) => new RegExp(s));
  const evidence = [];
  let packageReferenceCount = 0;
  let symbolMatchCount = 0;
  let reflectionHitCount = 0;

  for (const f of files) {
    const rel = normalizeRelPath(path.relative(repoDir, f));
    if (/(^|\/)(__tests__|tests?)\//i.test(rel) || /(test|spec)\.(ts|tsx|js|jsx|mjs|cjs)$/i.test(rel)) continue;
    let rawLines;
    let codeLines;
    if (scanContext) {
      rawLines = scanContext.getLines(rel) || [];
      codeLines = scanContext.getStrippedLines(rel, path.extname(f).toLowerCase()) || rawLines;
    } else {
      const rawText = fs.readFileSync(f, 'utf8');
      rawLines = rawText.split(/\r?\n/);
      codeLines = stripJsComments(rawText).split(/\r?\n/);
    }
    let imported = false;
    codeLines.forEach((line, idx) => {
      const importLineMatch = prefixes.some(
        (p) =>
          line.includes(`'${p}'`) ||
          line.includes(`"${p}"`) ||
          line.includes(`'${p}/`) ||
          line.includes(`"${p}/`)
      );
      if (importLineMatch) {
        imported = true;
        packageReferenceCount++;
        evidence.push({ file: rel, line: idx + 1, snippet: rawLines[idx].trim(), kind: 'import-or-ref' });
      }
      if (refRes.some((re) => re.test(line))) {
        reflectionHitCount++;
        evidence.push({ file: rel, line: idx + 1, snippet: rawLines[idx].trim(), kind: 'reflection-or-config-sink' });
      }
      if (imported && !importLineMatch && symRes.some((re) => re.test(line))) {
        symbolMatchCount++;
        evidence.push({ file: rel, line: idx + 1, snippet: rawLines[idx].trim(), kind: 'vulnerable-symbol' });
      }
    });
  }

  const transitiveParents = coConsumers[finding.packageKey] || [];
  const status =
    symbolMatchCount > 0
      ? 'REACHABLE'
      : reflectionHitCount > 0 ||
          (packageReferenceCount > 0 && symRes.length === 0) ||
          (packageReferenceCount === 0 && transitiveParents.length > 0)
        ? 'POTENTIALLY_REACHABLE'
        : 'UNREACHABLE';

  return {
    status,
    confidence: symbolMatchCount > 0 ? 0.92 : 0.85,
    packageReferenceCount,
    symbolMatchCount,
    reflectionHitCount,
    transitiveDependents: transitiveParents.length,
    transitiveParents,
    evidence
  };
}

export async function characterize(repoDir, { activeWorkers = 1, runtimeEnv = null, signal = null, timeoutMs = null } = {}) {
  const pkg = JSON.parse(fs.readFileSync(path.join(repoDir, 'package.json'), 'utf8'));
  if (!pkg.scripts?.test) {
    if (pkg.scripts?.build) {
      const bRun = await runNpm(repoDir, ['run', 'build'], { phase: 'characterize-build', activeWorkers, runtimeEnv, signal, timeoutMs });
      return { passed: bRun.exitCode === 0, exitCode: bRun.exitCode, timedOut: Boolean(bRun.timedOut), realBuildExecuted: true, blueprint: true, logPath: bRun.digest.logPath, digest: bRun.compactText };
    }
    return {
      passed: false,
      blueprint: true,
      realBuildExecuted: false,
      noTestsFound: true,
      message: 'No npm test/build script defined; add Vitest/Jest characterization tests before sealing baseline (STOP-003).'
    };
  }
  const { testArgs } = buildNodeAcceleration({ testScript: pkg.scripts.test, activeWorkers });
  const run = await runNpm(repoDir, testArgs, { phase: 'characterize', activeWorkers, runtimeEnv, signal, timeoutMs });
  return { passed: run.exitCode === 0, exitCode: run.exitCode, timedOut: Boolean(run.timedOut), realBuildExecuted: true, logPath: run.digest.logPath, digest: run.compactText };
}

export async function remediate(repoDir, plan) {
  const pkgPath = path.join(repoDir, 'package.json');
  const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
  if (plan.action === 'REMOVE_DEPENDENCY') {
    delete pkg.dependencies?.[plan.packageKey];
    delete pkg.devDependencies?.[plan.packageKey];
    fs.writeFileSync(pkgPath, JSON.stringify(pkg, null, 2) + '\n', 'utf8');
    return { applied: true, tier: 1, changedFiles: ['package.json'], summary: `Removed ${plan.packageKey}` };
  }
  if (plan.action === 'UPDATE_VERSION' && plan.targetVersion) {
    let remediationMode = 'DIRECT_VERSION_UPDATE';
    if (pkg.dependencies?.[plan.packageKey]) {
      pkg.dependencies[plan.packageKey] = plan.targetVersion;
    } else if (pkg.devDependencies?.[plan.packageKey]) {
      pkg.devDependencies[plan.packageKey] = plan.targetVersion;
    } else {
      remediationMode = 'TRANSITIVE_NPM_OVERRIDE';
      pkg.overrides = pkg.overrides || {};
      pkg.overrides[plan.packageKey] = plan.targetVersion;
      if (fs.existsSync(path.join(repoDir, 'pnpm-lock.yaml'))) {
        pkg.pnpm = pkg.pnpm || {};
        pkg.pnpm.overrides = pkg.pnpm.overrides || {};
        pkg.pnpm.overrides[plan.packageKey] = plan.targetVersion;
      }
    }
    fs.writeFileSync(pkgPath, JSON.stringify(pkg, null, 2) + '\n', 'utf8');
    return {
      applied: true,
      tier: 2,
      remediationMode,
      changedFiles: ['package.json'],
      summary:
        remediationMode === 'TRANSITIVE_NPM_OVERRIDE'
          ? `Pinned transitive dependency ${plan.packageKey} to ${plan.targetVersion} via package.json overrides`
          : `Updated ${plan.packageKey} to ${plan.targetVersion}`
    };
  }
  return { applied: false, tier: null, changedFiles: [], summary: 'Unsupported action' };
}

export async function verify(
  repoDir,
  {
    verifyExploits = true,
    syncLockfile = false,
    allowInstallScripts = false,
    activeWorkers = 1,
    runtimeEnv = null,
    extraTestArgs = null,
    signal = null,
    timeoutMs = null,
    runNpmImpl = null
  } = {}
) {
  const npmRunner = typeof runNpmImpl === 'function' ? runNpmImpl : runNpm;
  const pkg = JSON.parse(fs.readFileSync(path.join(repoDir, 'package.json'), 'utf8'));
  const env = verifyExploits ? { FOSS_VERIFY_EXPLOITS: 'true' } : {};
  let scriptsSuppressed = false;
  if (syncLockfile) {
    // v6.0-A P0 Supply-Chain Defense: suppress untrusted postinstall/preinstall lifecycle scripts by default
    const installArgs = ['install', '--no-audit', '--no-fund', '--prefer-offline'];
    if (!allowInstallScripts) {
      installArgs.push('--ignore-scripts');
      scriptsSuppressed = true;
    }
    const syncRun = await npmRunner(repoDir, installArgs, { phase: 'verify-sync', env, runtimeEnv, signal, timeoutMs });
    if (syncRun && syncRun.exitCode !== 0) {
      return {
        compiled: false,
        testsPassed: false,
        exploitBlocked: false,
        timedOut: Boolean(syncRun.timedOut),
        scriptsSuppressed,
        syncFailed: true,
        exitCode: syncRun.exitCode ?? 1,
        logPath: syncRun.digest?.logPath || null,
        digest: syncRun.compactText || 'npm install --ignore-scripts failed (e.g. Nexus 403 quarantine or ERESOLVE); refusing to test stale node_modules.'
      };
    }
  }
  if (!pkg.scripts?.test && !pkg.scripts?.build) {
    return {
      compiled: false,
      testsPassed: false,
      exploitBlocked: false,
      exitCode: 1,
      digest: 'No npm test or build script defined in package.json — static verification alone is NOT allowed.'
    };
  }
  let testRun = null;
  if (pkg.scripts?.test) {
    const { testArgs } = buildNodeAcceleration({ testScript: pkg.scripts.test, activeWorkers });
    const finalTestArgs =
      Array.isArray(extraTestArgs) && extraTestArgs.length > 0
        ? [...testArgs, ...(testArgs.includes('--') && extraTestArgs[0] === '--' ? extraTestArgs.slice(1) : extraTestArgs)]
        : testArgs;
    testRun = await npmRunner(repoDir, finalTestArgs, { phase: 'verify-test', env, runtimeEnv, activeWorkers, signal, timeoutMs });
  }
  let buildOk = true;
  let buildLog = null;
  let buildDigest = null;
  let buildExit = 0;
  let buildTimedOut = false;
  // Fail-fast: skip `npm run build` if unit tests already failed (saves 15–60s on broken trials!)
  if (pkg.scripts?.build && (!testRun || testRun.exitCode === 0)) {
    const buildRun = await npmRunner(repoDir, ['run', 'build'], { phase: 'verify-build', env, runtimeEnv, activeWorkers, signal, timeoutMs });
    buildOk = buildRun.exitCode === 0;
    buildLog = buildRun.digest.logPath;
    buildDigest = buildRun.compactText;
    buildExit = buildRun.exitCode;
    buildTimedOut = Boolean(buildRun.timedOut);
  }
  const testsPassed = testRun ? testRun.exitCode === 0 : buildOk;
  const hasExploitTests = verifyExploits && repoHasExploitProofTests(repoDir);
  return {
    compiled: buildOk,
    testsPassed,
    timedOut: Boolean(testRun?.timedOut || buildTimedOut),
    exploitBlocked: Boolean(testsPassed && buildOk && hasExploitTests),
    scriptsSuppressed,
    exitCode: testRun && testRun.exitCode !== 0 ? testRun.exitCode : buildExit,
    logPath: testRun?.digest?.logPath || buildLog,
    buildLogPath: buildLog,
    digest: testRun?.compactText || buildDigest || ''
  };
}
