import fs from 'node:fs';
import path from 'node:path';
import { compactToolOutput } from '../../harness/lib/aci-logger.mjs';
import { buildPythonAcceleration } from '../../harness/lib/build-accelerator.mjs';
import { resolveAdaptiveBuildTimeoutMs, spawnAsync } from '../../harness/lib/exec-async.mjs';
import { FAST_FAIL_BUILD_ABORT_RE } from '../../harness/lib/nexus-quarantine.mjs';
import { getStateDir, normalizeRelPath } from '../../harness/lib/state-machine.mjs';

const PY_IGNORE_DIRS = new Set([
  '.git',
  '.venv',
  'venv',
  '__pycache__',
  '.pytest_cache',
  '.mypy_cache',
  '.ruff_cache',
  '.tox',
  'node_modules',
  'build',
  'dist',
  'site-packages',
  '.foss-remediator',
  '.opencode'
]);

function formatDigestText(digest) {
  if (!digest) return '';
  const lines = digest.errorHighlights?.length ? digest.errorHighlights : digest.summaryLines || [];
  return lines.join('\n');
}

function resolvePythonExecutable(repoDir) {
  const isWin = process.platform === 'win32';
  const venvPy = path.join(repoDir, '.venv', isWin ? 'Scripts' : 'bin', isWin ? 'python.exe' : 'python');
  if (fs.existsSync(venvPy)) return venvPy;
  const altVenvPy = path.join(repoDir, 'venv', isWin ? 'Scripts' : 'bin', isWin ? 'python.exe' : 'python');
  if (fs.existsSync(altVenvPy)) return altVenvPy;
  return isWin ? 'python' : 'python3';
}

function stripPythonComments(source) {
  // Strip triple-quoted docstrings preserving line counts, then # comments outside strings
  const noDoc = source.replace(/("""[\s\S]*?"""|'''[\s\S]*?''')/g, (m) => m.replace(/[^\r\n]/g, ' '));
  return noDoc.replace(/(["'])(?:\\.|(?!\1).)*\1|#[^\r\n]*/g, (m, q) => (q ? m : ''));
}

async function runPytest(repoDir, args, { phase = 'pytest', env = {}, runtimeEnv = null, activeWorkers = 1, signal = null, timeoutMs = null } = {}) {
  const adaptive = resolveAdaptiveBuildTimeoutMs({ ecosystem: 'python-pip', phase: 'build', requestedTimeoutMs: timeoutMs });
  const py = resolvePythonExecutable(repoDir);
  const accel = buildPythonAcceleration({ repoDir, activeWorkers });
  const res = await spawnAsync(py, ['-m', 'pytest', ...args], {
    cwd: repoDir,
    env: { ...accel.extraEnv, ...process.env, ...(runtimeEnv || {}), ...env },
    maxBuffer: 15 * 1024 * 1024,
    signal,
    timeoutMs: adaptive.timeoutMs,
    idleTimeoutMs: adaptive.idleTimeoutMs,
    maxTimeoutMs: adaptive.maxTimeoutMs,
    abortOnOutputPattern: FAST_FAIL_BUILD_ABORT_RE
  });
  const digest = compactToolOutput({
    logDir: path.join(getStateDir(repoDir), 'logs'),
    phase,
    rawStdout: res.stdout || '',
    rawStderr: res.stderr || '',
    exitCode: res.status ?? 1
  });
  return {
    exitCode: res.status ?? 1,
    timedOut: Boolean(res.timedOut),
    stdout: res.stdout || '',
    stderr: res.stderr || '',
    digest,
    compactText: formatDigestText(digest)
  };
}

export async function detect(repoDir) {
  const manifests = ['requirements.txt', 'pyproject.toml'].filter((f) => fs.existsSync(path.join(repoDir, f)));
  if (manifests.length === 0) return { matched: false, confidence: 0, buildTool: null, manifests: [] };
  return { matched: true, confidence: 0.95, buildTool: manifests.includes('pyproject.toml') ? 'uv/pip' : 'pip', manifests };
}

function parseTomlPackageLock(rawText) {
  const out = [];
  const blocks = String(rawText || '').split(/^\[\[package\]\]/m).slice(1);
  for (const b of blocks) {
    const name = b.match(/^\s*name\s*=\s*["']([^"']+)["']/m)?.[1];
    const ver = b.match(/^\s*version\s*=\s*["']([^"']+)["']/m)?.[1];
    if (name && ver) out.push({ name, version: ver });
  }
  return out;
}

function repoHasPythonExploitTests(repoDir) {
  const testsDir = path.join(repoDir, 'tests');
  if (!fs.existsSync(testsDir)) return false;
  const stack = [testsDir];
  while (stack.length > 0) {
    const cur = stack.pop();
    for (const e of fs.readdirSync(cur, { withFileTypes: true })) {
      const full = path.join(cur, e.name);
      if (e.isDirectory()) stack.push(full);
      else if (e.name.endsWith('.py')) {
        try {
          if (/FOSS_VERIFY_EXPLOITS|FOSS_VERIFY_REMOVED/i.test(fs.readFileSync(full, 'utf8'))) return true;
        } catch {
          // ignore
        }
      }
    }
  }
  return false;
}

export async function inventory(repoDir) {
  const components = [];
  const seen = new Set();
  const addComp = (name, version, direct = true, scope = 'runtime') => {
    const k = String(name).toLowerCase();
    if (seen.has(k)) return;
    seen.add(k);
    components.push({ group: null, name, version, scope, direct, purl: `pkg:pypi/${name}@${version}` });
  };

  const reqPath = path.join(repoDir, 'requirements.txt');
  if (fs.existsSync(reqPath)) {
    for (const line of fs.readFileSync(reqPath, 'utf8').split(/\r?\n/)) {
      const clean = line.split('#')[0].trim();
      const m = clean.match(/^([a-zA-Z0-9._-]+)\s*==\s*([a-zA-Z0-9._+-]+)/);
      if (m) addComp(m[1], m[2], true, 'runtime');
    }
  }
  const pyprojPath = path.join(repoDir, 'pyproject.toml');
  if (fs.existsSync(pyprojPath)) {
    const toml = fs.readFileSync(pyprojPath, 'utf8');
    for (const m of toml.matchAll(/["']([a-zA-Z0-9._-]+)\s*(?:==|>=|~=)\s*([a-zA-Z0-9._+-]+)["']/g)) {
      addComp(m[1], m[2], true, 'runtime');
    }
  }
  let resolutionSource = 'requirements-static';
  for (const lockName of ['uv.lock', 'poetry.lock']) {
    const lockPath = path.join(repoDir, lockName);
    if (!fs.existsSync(lockPath)) continue;
    resolutionSource = lockName;
    for (const pkg of parseTomlPackageLock(fs.readFileSync(lockPath, 'utf8'))) {
      addComp(pkg.name, pkg.version, false, 'transitive');
    }
  }
  return { format: 'cyclonedx-1.5', resolutionSource, components, coConsumers: {} };
}

export async function reachability(repoDir, finding, { coConsumers = {}, scanContext = null } = {}) {
  const normPkg = finding.packageKey ? String(finding.packageKey).toLowerCase().replace(/-/g, '_') : null;
  const prefixes = (
    finding.importPrefixes?.length ? finding.importPrefixes : [finding.packageKey, normPkg]
  ).filter(Boolean);
  if (prefixes.length === 0) {
    return {
      status: 'POTENTIALLY_REACHABLE',
      confidence: 0.4,
      packageReferenceCount: 0,
      symbolMatchCount: 0,
      reflectionHitCount: 0,
      templateSymbolCount: 0,
      transitiveDependents: (coConsumers[finding.packageKey] || []).length,
      transitiveParents: coConsumers[finding.packageKey] || [],
      failClosedReason: 'No importPrefixes or packageKey available',
      evidence: []
    };
  }
  const prefixImportRegexes = prefixes.map(
    (p) => new RegExp(`\\b(?:import|from)\\s+${p.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`, 'i')
  );
  const symRes = (finding.vulnerableSymbols || []).map((s) => new RegExp(s));
  const refRes = (finding.reflectionSinks || []).map((s) => new RegExp(s));
  const evidence = [];
  let packageReferenceCount = 0;
  let symbolMatchCount = 0;
  let reflectionHitCount = 0;
  let templateSymbolCount = 0;

  const collectPyFiles = () => {
    const pyFiles = [];
    const tplFiles = [];
    const walk = (d) => {
      for (const e of fs.readdirSync(d, { withFileTypes: true })) {
        if (PY_IGNORE_DIRS.has(e.name)) continue;
        const full = path.join(d, e.name);
        if (e.isDirectory()) walk(full);
        else if (e.name.endsWith('.py')) {
          const rel = normalizeRelPath(path.relative(repoDir, full));
          if (/(^|\/)tests?\//i.test(rel) || /(^|\/)test_[^/]+\.py$/i.test(rel)) continue;
          pyFiles.push({ full, rel });
        } else if (/\.(html|htm|jinja|jinja2|j2)$/i.test(e.name)) {
          const rel = normalizeRelPath(path.relative(repoDir, full));
          if (/(^|\/)tests?\//i.test(rel)) continue;
          tplFiles.push({ full, rel });
        }
      }
    };
    walk(repoDir);
    return { pyFiles, tplFiles };
  };

  const { pyFiles, tplFiles } = scanContext
    ? scanContext.getOrCompute('__python_pip_reach_files__', collectPyFiles)
    : collectPyFiles();

  for (const { full, rel } of pyFiles) {
    let rawLines;
    let codeLines;
    if (scanContext) {
      rawLines = scanContext.getLines(rel) || [];
      codeLines = scanContext.getStrippedLines(rel, '.py') || rawLines;
    } else {
      const raw = fs.readFileSync(full, 'utf8');
      rawLines = raw.split(/\r?\n/);
      codeLines = stripPythonComments(raw).split(/\r?\n/);
    }
    let imp = false;
    codeLines.forEach((line, idx) => {
      const isImportLine = prefixImportRegexes.some((re) => re.test(line));
      if (isImportLine) {
        imp = true;
        packageReferenceCount++;
        evidence.push({ file: rel, line: idx + 1, snippet: rawLines[idx].trim(), kind: 'import-or-ref' });
      }
      if (refRes.some((re) => re.test(line))) {
        reflectionHitCount++;
        evidence.push({ file: rel, line: idx + 1, snippet: rawLines[idx].trim(), kind: 'reflection-or-config-sink' });
      }
      if (imp && !isImportLine && symRes.some((re) => re.test(line))) {
        symbolMatchCount++;
        evidence.push({ file: rel, line: idx + 1, snippet: rawLines[idx].trim(), kind: 'vulnerable-symbol' });
      }
    });
  }

  if (symRes.length > 0) {
    for (const { full, rel } of tplFiles) {
      const rawLines = scanContext ? scanContext.getLines(rel) || [] : fs.readFileSync(full, 'utf8').split(/\r?\n/);
      rawLines.forEach((line, idx) => {
        if (symRes.some((re) => re.test(line))) {
          templateSymbolCount++;
          symbolMatchCount++;
          packageReferenceCount++;
          evidence.push({ file: rel, line: idx + 1, snippet: line.trim(), kind: 'template-vulnerable-symbol' });
        }
      });
    }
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
    confidence: symbolMatchCount > 0 ? 0.94 : 0.85,
    packageReferenceCount,
    symbolMatchCount,
    reflectionHitCount,
    templateSymbolCount,
    transitiveDependents: transitiveParents.length,
    transitiveParents,
    evidence
  };
}

export async function characterize(repoDir, { activeWorkers = 1, runtimeEnv = null, signal = null, timeoutMs = null } = {}) {
  const testsDir = path.join(repoDir, 'tests');
  if (!fs.existsSync(testsDir)) {
    return {
      passed: false,
      blueprint: true,
      realBuildExecuted: false,
      noTestsFound: true,
      message: 'No tests/ directory found; add pytest characterization tests before sealing baseline (STOP-003).'
    };
  }
  const { pytestArgs } = buildPythonAcceleration({ repoDir, activeWorkers });
  const run = await runPytest(repoDir, pytestArgs, { phase: 'characterize', activeWorkers, runtimeEnv, signal, timeoutMs });
  return { passed: run.exitCode === 0, exitCode: run.exitCode, timedOut: Boolean(run.timedOut), realBuildExecuted: true, logPath: run.digest.logPath, digest: run.compactText };
}

export async function remediate(repoDir, plan) {
  const reqPath = path.join(repoDir, 'requirements.txt');
  if (!fs.existsSync(reqPath)) return { applied: false, tier: null, changedFiles: [], summary: 'requirements.txt not found' };
  let text = fs.readFileSync(reqPath, 'utf8');
  const escaped = plan.packageKey.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  if (plan.action === 'REMOVE_DEPENDENCY') {
    text = text.replace(new RegExp(`^${escaped}\\s*==.*\\r?\\n?`, 'mi'), '');
    fs.writeFileSync(reqPath, text, 'utf8');
    return { applied: true, tier: 1, changedFiles: ['requirements.txt'], summary: `Removed ${plan.packageKey}` };
  }
  if (plan.action === 'UPDATE_VERSION' && plan.targetVersion) {
    const lineRe = new RegExp(`^(${escaped}\\s*(?:==|>=|~=)\\s*)([^\\s#]+)`, 'mi');
    if (lineRe.test(text)) {
      text = text.replace(lineRe, `$1${plan.targetVersion}`);
      fs.writeFileSync(reqPath, text, 'utf8');
      return {
        applied: true,
        tier: 2,
        remediationMode: 'DIRECT_VERSION_UPDATE',
        changedFiles: ['requirements.txt'],
        summary: `Pinned ${plan.packageKey}==${plan.targetVersion}`
      };
    }
    // Transitive dependency not explicitly listed in requirements.txt: add minimal constraint pin
    const suffix = text.endsWith('\n') || text.length === 0 ? '' : '\n';
    text = `${text}${suffix}# Transitive CVE constraint (foss-remediator)\n${plan.packageKey}>=${plan.targetVersion}\n`;
    fs.writeFileSync(reqPath, text, 'utf8');
    return {
      applied: true,
      tier: 2,
      remediationMode: 'TRANSITIVE_PIP_CONSTRAINT',
      changedFiles: ['requirements.txt'],
      summary: `Pinned transitive dependency ${plan.packageKey}>=${plan.targetVersion} in requirements.txt`
    };
  }
  return { applied: false, tier: null, changedFiles: [], summary: 'Unsupported action' };
}

export async function verify(repoDir, { verifyExploits = true, failFast = false, activeWorkers = 1, runtimeEnv = null, extraTestArgs = null, signal = null, timeoutMs = null } = {}) {
  const testsDir = path.join(repoDir, 'tests');
  const env = verifyExploits ? { FOSS_VERIFY_EXPLOITS: 'true' } : {};
  if (!fs.existsSync(testsDir)) {
    // Best-effort compile check excluding .venv/venv/.git/node_modules so compileall finishes in <0.5s!
    const adaptive = resolveAdaptiveBuildTimeoutMs({ ecosystem: 'python-pip', phase: 'build', requestedTimeoutMs: timeoutMs });
    const py = resolvePythonExecutable(repoDir);
    const compileRes = await spawnAsync(
      py,
      ['-m', 'compileall', '-q', '-x', '(\\.venv|venv|\\.git|node_modules|__pycache__|\\.foss-remediator|\\.tox)', '.'],
      {
        cwd: repoDir,
        env: { ...process.env, ...(runtimeEnv || {}), ...env },
        maxBuffer: 15 * 1024 * 1024,
        signal,
        timeoutMs: adaptive.timeoutMs,
        idleTimeoutMs: adaptive.idleTimeoutMs,
        maxTimeoutMs: adaptive.maxTimeoutMs
      }
    );
    const digest = compactToolOutput({
      logDir: path.join(getStateDir(repoDir), 'logs'),
      phase: 'verify-compileall',
      rawStdout: compileRes.stdout || '',
      rawStderr: compileRes.stderr || '',
      exitCode: compileRes.status ?? 1
    });
    const ok = (compileRes.status ?? 1) === 0;
    return {
      compiled: ok,
      // STOP-003 (Principle #8): syntax-only compileall without real pytest execution NEVER marks testsPassed=true!
      testsPassed: false,
      testsExecuted: 0,
      noTestsFound: true,
      timedOut: Boolean(compileRes.timedOut),
      exploitBlocked: false,
      exitCode: ok ? 1 : (compileRes.status ?? 1),
      logPath: digest.logPath,
      digest: `${formatDigestText(digest)}\nNo tests/ directory found — syntax-only compileall cannot verify behavior (STOP-003).`
    };
  }
  const { pytestArgs } = buildPythonAcceleration({ repoDir, activeWorkers, failFast });
  const finalPytestArgs = Array.isArray(extraTestArgs) && extraTestArgs.length > 0 ? [...pytestArgs, ...extraTestArgs] : pytestArgs;
  const run = await runPytest(repoDir, finalPytestArgs, { phase: 'verify', env, runtimeEnv, activeWorkers, signal, timeoutMs });
  const hasExploitTests = verifyExploits && repoHasPythonExploitTests(repoDir);
  return {
    compiled: run.exitCode === 0,
    testsPassed: run.exitCode === 0,
    timedOut: Boolean(run.timedOut),
    exploitBlocked: Boolean(run.exitCode === 0 && hasExploitTests),
    exitCode: run.exitCode,
    logPath: run.digest.logPath,
    digest: run.compactText
  };
}
