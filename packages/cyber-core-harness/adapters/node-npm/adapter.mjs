import fs from 'node:fs';
import path from 'node:path';
import { compactToolOutput } from '../../harness/lib/aci-logger.mjs';
import { spawnAsync } from '../../harness/lib/exec-async.mjs';
import { getStateDir, normalizeRelPath } from '../../harness/lib/state-machine.mjs';

function walkCode(dir, acc = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (['node_modules', '.git', 'dist', 'build', '.foss-remediator', '.opencode', 'coverage'].includes(entry.name)) continue;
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

async function runNpm(repoDir, args, { phase = 'npm', env = {} } = {}) {
  const isWin = process.platform === 'win32';
  const mergedEnv = { ...process.env, ...env };
  const res = isWin
    ? await spawnAsync('cmd.exe', ['/d', '/c', 'npm.cmd', ...args], {
        cwd: repoDir,
        env: mergedEnv,
        maxBuffer: 15 * 1024 * 1024
      })
    : await spawnAsync('npm', args, {
        cwd: repoDir,
        env: mergedEnv,
        maxBuffer: 15 * 1024 * 1024
      });

  const digest = compactToolOutput({
    logDir: path.join(getStateDir(repoDir), 'logs'),
    phase,
    stdout: res.stdout || '',
    stderr: res.stderr || '',
    exitCode: res.status ?? 1
  });
  return { exitCode: res.status ?? 1, stdout: res.stdout || '', stderr: res.stderr || '', digest };
}

export async function detect(repoDir) {
  const pkg = path.join(repoDir, 'package.json');
  if (!fs.existsSync(pkg)) return { matched: false, confidence: 0, buildTool: null, manifests: [] };
  const buildTool = fs.existsSync(path.join(repoDir, 'pnpm-lock.yaml')) ? 'pnpm' : 'npm';
  return { matched: true, confidence: 0.95, buildTool, manifests: ['package.json'] };
}

export async function inventory(repoDir) {
  const pkgPath = path.join(repoDir, 'package.json');
  const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
  const lockPath = path.join(repoDir, 'package-lock.json');
  const lockPackages = fs.existsSync(lockPath)
    ? JSON.parse(fs.readFileSync(lockPath, 'utf8')).packages || {}
    : {};

  const components = [];
  const coConsumers = {};

  for (const [scope, deps] of [
    ['runtime', pkg.dependencies || {}],
    ['dev', pkg.devDependencies || {}],
    ['override', pkg.overrides || {}],
    ['override', pkg.pnpm?.overrides || {}]
  ]) {
    for (const [name, rawVer] of Object.entries(deps)) {
      const lockedVer = scope === 'override' ? null : lockPackages[`node_modules/${name}`]?.version;
      const version = lockedVer || String(rawVer).replace(/^[\^~>=<\s]+/, '');
      if (!components.some((c) => c.name === name)) {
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

  // Record transitive co-consumers from package-lock.json when available
  for (const [pkgPathKey, meta] of Object.entries(lockPackages)) {
    if (!pkgPathKey || pkgPathKey === '') continue;
    const parentName = pkgPathKey.replace(/^node_modules\//, '');
    for (const depName of Object.keys(meta.dependencies || {})) {
      if (!coConsumers[depName]) coConsumers[depName] = [];
      if (!coConsumers[depName].includes(parentName)) coConsumers[depName].push(parentName);
    }
  }

  return {
    format: 'cyclonedx-1.5',
    resolutionSource: fs.existsSync(lockPath) ? 'package-lock.json' : 'package-json-static',
    components,
    coConsumers
  };
}

export async function reachability(repoDir, finding, { coConsumers = {} } = {}) {
  const files = walkCode(repoDir);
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
    const rawText = fs.readFileSync(f, 'utf8');
    const rawLines = rawText.split(/\r?\n/);
    const codeLines = stripJsComments(rawText).split(/\r?\n/);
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

export async function characterize(repoDir) {
  const pkg = JSON.parse(fs.readFileSync(path.join(repoDir, 'package.json'), 'utf8'));
  if (!pkg.scripts?.test) {
    return { passed: true, blueprint: true, message: 'No npm test script defined; add Vitest/Jest characterization tests.' };
  }
  const run = await runNpm(repoDir, ['test', '--', '--run'], { phase: 'characterize' });
  return { passed: run.exitCode === 0, exitCode: run.exitCode, logPath: run.digest.logPath, digest: run.digest.compact };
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

export async function verify(repoDir, { verifyExploits = true } = {}) {
  const pkg = JSON.parse(fs.readFileSync(path.join(repoDir, 'package.json'), 'utf8'));
  const env = verifyExploits ? { FOSS_VERIFY_EXPLOITS: 'true' } : {};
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
    testRun = await runNpm(repoDir, ['test', '--', '--run'], { phase: 'verify-test', env });
  }
  let buildOk = true;
  let buildLog = null;
  let buildDigest = null;
  let buildExit = 0;
  if (pkg.scripts?.build) {
    const buildRun = await runNpm(repoDir, ['run', 'build'], { phase: 'verify-build', env });
    buildOk = buildRun.exitCode === 0;
    buildLog = buildRun.digest.logPath;
    buildDigest = buildRun.digest.compact;
    buildExit = buildRun.exitCode;
  }
  const testsPassed = testRun ? testRun.exitCode === 0 : buildOk;
  return {
    compiled: buildOk,
    testsPassed,
    exploitBlocked: testsPassed && buildOk && verifyExploits,
    exitCode: testRun && testRun.exitCode !== 0 ? testRun.exitCode : buildExit,
    logPath: testRun?.digest?.logPath || buildLog,
    buildLogPath: buildLog,
    digest: testRun?.digest?.compact || buildDigest || ''
  };
}
