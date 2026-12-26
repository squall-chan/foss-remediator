import fs from 'node:fs';
import path from 'node:path';
import { resolveAdaptiveBuildTimeoutMs, spawnAsync } from '../../harness/lib/exec-async.mjs';
import { buildDotnetAcceleration } from '../../harness/lib/build-accelerator.mjs';
import { compactToolOutput } from '../../harness/lib/aci-logger.mjs';
import { FAST_FAIL_BUILD_ABORT_RE } from '../../harness/lib/nexus-quarantine.mjs';
import { getStateDir, normalizeRelPath } from '../../harness/lib/state-machine.mjs';

const IGNORE_DIRS = new Set(['.git', 'bin', 'obj', 'packages', 'TestResults', '.vs', 'node_modules', '.foss-remediator']);

function findDotnetManifests(repoDir) {
  const found = [];
  const walk = (dir, depth = 0) => {
    if (depth > 4) return;
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      if (IGNORE_DIRS.has(e.name)) continue;
      const full = path.join(dir, e.name);
      if (e.isDirectory()) walk(full, depth + 1);
      else if (e.isFile() && (e.name.endsWith('.csproj') || e.name.toLowerCase() === 'directory.packages.props')) {
        found.push(normalizeRelPath(path.relative(repoDir, full)));
      }
    }
  };
  walk(repoDir, 0);
  return found.sort();
}

export async function detect(repoDir) {
  const manifests = findDotnetManifests(repoDir);
  if (manifests.length === 0) return { matched: false, confidence: 0, buildTool: null, manifests: [] };
  return { matched: true, confidence: 0.95, buildTool: 'dotnet', manifests };
}

export async function inventory(repoDir) {
  const components = [];
  const seen = new Set();
  const centralVersions = new Map();
  const manifests = findDotnetManifests(repoDir);

  // First pass: capture Central Package Management versions from Directory.Packages.props
  for (const rel of manifests) {
    if (path.basename(rel).toLowerCase() !== 'directory.packages.props') continue;
    const xml = fs.readFileSync(path.join(repoDir, rel), 'utf8');
    for (const m of xml.matchAll(/<PackageVersion\s+[^>]*Include="([^"]+)"[^>]*Version="([^"]+)"/gi)) {
      centralVersions.set(m[1].toLowerCase(), m[2]);
    }
  }

  for (const rel of manifests) {
    const xml = fs.readFileSync(path.join(repoDir, rel), 'utf8');
    for (const m of xml.matchAll(/<Package(?:Reference|Version)\s+([^>]+?)\/?\s*>/gi)) {
      const attrs = m[1];
      const inc = attrs.match(/Include="([^"]+)"/i)?.[1];
      const ver = attrs.match(/Version="([^"]+)"/i)?.[1] || (inc ? centralVersions.get(inc.toLowerCase()) : null);
      if (!inc || !ver) continue;
      const dedupKey = `${inc.toLowerCase()}@${ver}`;
      if (seen.has(dedupKey)) continue;
      seen.add(dedupKey);
      components.push({
        group: null,
        name: inc,
        version: ver,
        scope: 'runtime',
        direct: true,
        manifest: rel,
        purl: `pkg:nuget/${inc}@${ver}`
      });
    }
  }
  return { format: 'cyclonedx-1.5', resolutionSource: 'csproj-static', components, coConsumers: {} };
}

export async function reachability(repoDir, finding) {
  const prefixes = finding.importPrefixes?.length ? finding.importPrefixes : [finding.packageKey];
  const symRes = (finding.vulnerableSymbols || []).map((s) => new RegExp(s));
  const refRes = (finding.reflectionSinks || []).map((s) => new RegExp(s));
  const evidence = [];
  let packageReferenceCount = 0;
  let symbolMatchCount = 0;
  let reflectionHitCount = 0;

  const walk = (d) => {
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      if (IGNORE_DIRS.has(e.name)) continue;
      const full = path.join(d, e.name);
      if (e.isDirectory()) walk(full);
      else if (e.name.endsWith('.cs') && !e.name.endsWith('Tests.cs') && !e.name.endsWith('Test.cs')) {
        const rel = normalizeRelPath(path.relative(repoDir, full));
        const lines = fs.readFileSync(full, 'utf8').split(/\r?\n/);
        let imp = false;
        lines.forEach((line, idx) => {
          if (/^\s*(\/\/|\/\*|\*)/.test(line)) return;
          if (prefixes.some((p) => line.includes(`using ${p}`))) {
            imp = true;
            packageReferenceCount++;
            evidence.push({ file: rel, line: idx + 1, snippet: line.trim(), kind: 'import-or-ref' });
          }
          if (refRes.some((re) => re.test(line))) {
            reflectionHitCount++;
            evidence.push({ file: rel, line: idx + 1, snippet: line.trim(), kind: 'reflection-or-config-sink' });
          }
          if (imp && symRes.some((re) => re.test(line))) {
            symbolMatchCount++;
            evidence.push({ file: rel, line: idx + 1, snippet: line.trim(), kind: 'vulnerable-symbol' });
          }
        });
      }
    }
  };
  walk(repoDir);
  const status =
    symbolMatchCount > 0
      ? 'REACHABLE'
      : reflectionHitCount > 0 || (packageReferenceCount > 0 && symRes.length === 0)
        ? 'POTENTIALLY_REACHABLE'
        : 'UNREACHABLE';
  return { status, confidence: 0.85, packageReferenceCount, symbolMatchCount, reflectionHitCount, transitiveDependents: 0, evidence };
}

async function runDotnetTest(
  repoDir,
  {
    timeoutMs = null,
    filter = null,
    verifyExploits = true,
    activeWorkers = 1,
    noRestore = false,
    noBuild = false,
    ephemeralCi = false,
    env = null,
    runtimeEnv = null,
    extraDotnetArgs = null,
    phase = 'verify',
    spawnImpl = spawnAsync,
    signal = null
  } = {}
) {
  const adaptive = resolveAdaptiveBuildTimeoutMs({ ecosystem: 'dotnet-nuget', phase: 'build', requestedTimeoutMs: timeoutMs });
  const accel = buildDotnetAcceleration({ repoDir, activeWorkers, noRestore, noBuild, ephemeralCi, filter });
  const args = [...accel.args, ...(Array.isArray(extraDotnetArgs) ? extraDotnetArgs : [])];
  const extraEnv = { ...accel.extraEnv, ...(verifyExploits ? { FOSS_VERIFY_EXPLOITS: 'true' } : {}), ...(runtimeEnv || {}), ...(env || {}) };
  const res = await spawnImpl('dotnet', args, {
    cwd: repoDir,
    env: { ...process.env, ...extraEnv },
    timeoutMs: adaptive.timeoutMs,
    idleTimeoutMs: adaptive.idleTimeoutMs,
    maxTimeoutMs: adaptive.maxTimeoutMs,
    abortOnOutputPattern: FAST_FAIL_BUILD_ABORT_RE,
    signal
  });
  const combined = `${res.stdout || ''}\n${res.stderr || ''}`;
  const digest = compactToolOutput({
    logDir: path.join(getStateDir(repoDir), 'logs'),
    phase: `dotnet-${phase}`,
    rawStdout: res.stdout || '',
    rawStderr: res.stderr || '',
    exitCode: res.status ?? 1
  });
  const compactText = (digest.summaryLines || []).join('\n');
  const toolMissing = res.error?.code === 'ENOENT' || /not recognized|ENOENT|cannot find the file/i.test(String(res.error?.message || ''));
  const passed = !toolMissing && !res.error && res.status === 0;
  // Support both legacy VSTest (`Total tests: N`, `Passed! - Failed: 0, Passed: N`) and .NET 10 MTP (`total: N`, `succeeded: N`)
  const testsRunMatch = combined.match(/Total tests:\s*(\d+)|Passed!\s*-\s*Failed:\s*0,\s*Passed:\s*(\d+)|\btotal:\s*(\d+),\s*failed:\s*0,\s*succeeded:\s*(\d+)/i);
  // STOP-003 (Principle #8): NEVER fabricate testsExecuted=1 when dotnet test reports 0 tests!
  const testsExecuted = testsRunMatch
    ? Number(testsRunMatch[1] || testsRunMatch[2] || testsRunMatch[4] || testsRunMatch[3] || 0)
    : 0;
  const compiled = passed || (!toolMissing && !/Build FAILED|error CS\d+/i.test(combined));
  return {
    passed: passed && testsExecuted > 0,
    compiled,
    testsPassed: passed && testsExecuted > 0,
    testsExecuted,
    exploitBlocked: passed && verifyExploits && Boolean(filter) && testsExecuted > 0,
    toolMissing,
    exitCode: passed && testsExecuted > 0 ? 0 : (res.status || 1),
    command: `dotnet ${args.join(' ')}`,
    logPath: digest.logPath,
    digest: compactText,
    output: compactText,
    error: toolMissing
      ? 'dotnet CLI is not installed or not in PATH — real .NET build/test verification could not execute (STOP-003).'
      : passed && testsExecuted === 0
        ? 'dotnet test executed 0 tests — real test verification required (STOP-003).'
        : String(res.stderr || res.error?.message || '').slice(-4096)
  };
}

export async function characterize(repoDir, opts = {}) {
  return runDotnetTest(repoDir, { ...opts, phase: 'characterize' });
}

export async function remediate(repoDir, plan) {
  const files = findDotnetManifests(repoDir);
  if (!files.length) return { applied: false, tier: null, changedFiles: [], summary: 'No .csproj or Directory.Packages.props found' };
  if (plan.action === 'UPDATE_VERSION' && plan.targetVersion) {
    const escapedPkg = String(plan.packageKey).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const changedFiles = [];
    const refRe = new RegExp(`(<Package(?:Reference|Version)\\s+[^>]*Include="${escapedPkg}"[^>]*Version=")([^"]+)(")`, 'gi');
    for (const rel of files) {
      const target = path.join(repoDir, rel);
      const before = fs.readFileSync(target, 'utf8');
      const after = before.replace(refRe, `$1${plan.targetVersion}$3`);
      if (after !== before) {
        fs.writeFileSync(target, after, 'utf8');
        changedFiles.push(rel);
      }
    }
    if (changedFiles.length > 0) {
      return { applied: true, tier: 2, changedFiles, summary: `Updated ${plan.packageKey} to ${plan.targetVersion} in ${changedFiles.join(', ')}` };
    }
    return { applied: false, tier: null, changedFiles: [], summary: `PackageReference/PackageVersion for ${plan.packageKey} not found` };
  }
  return { applied: false, tier: null, changedFiles: [], summary: 'Unsupported action' };
}

export async function verify(repoDir, opts = {}) {
  return runDotnetTest(repoDir, opts);
}
