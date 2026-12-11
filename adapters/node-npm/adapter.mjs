import fs from 'node:fs';
import path from 'node:path';
import { normalizeRelPath } from '../../harness/lib/state-machine.mjs';

function walkCode(dir, acc = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (['node_modules', '.git', 'dist', 'build', '.foss-remediator'].includes(entry.name)) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walkCode(full, acc);
    else if (/\.(ts|tsx|js|mjs|cjs)$/.test(entry.name)) acc.push(full);
  }
  return acc;
}

export async function detect(repoDir) {
  const pkg = path.join(repoDir, 'package.json');
  if (!fs.existsSync(pkg)) return { matched: false, confidence: 0, buildTool: null, manifests: [] };
  const buildTool = fs.existsSync(path.join(repoDir, 'pnpm-lock.yaml')) ? 'pnpm' : 'npm';
  return { matched: true, confidence: 0.95, buildTool, manifests: ['package.json'] };
}

export async function inventory(repoDir) {
  const pkg = JSON.parse(fs.readFileSync(path.join(repoDir, 'package.json'), 'utf8'));
  const components = [];
  for (const [scope, deps] of [
    ['runtime', pkg.dependencies || {}],
    ['dev', pkg.devDependencies || {}]
  ]) {
    for (const [name, rawVer] of Object.entries(deps)) {
      const version = String(rawVer).replace(/^[\^~>=<\s]+/, '');
      components.push({ group: null, name, version, scope, direct: true, purl: `pkg:npm/${name}@${version}` });
    }
  }
  return { format: 'cyclonedx-1.5', resolutionSource: 'package-json-static', components, coConsumers: {} };
}

export async function reachability(repoDir, finding) {
  const files = walkCode(repoDir);
  const prefixes = finding.importPrefixes?.length ? finding.importPrefixes : [finding.packageKey];
  const symRes = (finding.vulnerableSymbols || []).map((s) => new RegExp(s));
  const refRes = (finding.reflectionSinks || []).map((s) => new RegExp(s));
  const evidence = [];
  let packageReferenceCount = 0;
  let symbolMatchCount = 0;
  let reflectionHitCount = 0;

  for (const f of files) {
    const rel = normalizeRelPath(path.relative(repoDir, f));
    if (/(test|spec)\.(ts|js|mjs)$/i.test(rel)) continue;
    const lines = fs.readFileSync(f, 'utf8').split(/\r?\n/);
    let imported = false;
    lines.forEach((line, idx) => {
      if (prefixes.some((p) => line.includes(`'${p}'`) || line.includes(`"${p}"`))) {
        imported = true;
        packageReferenceCount++;
        evidence.push({ file: rel, line: idx + 1, snippet: line.trim(), kind: 'import-or-ref' });
      }
      if (refRes.some((re) => re.test(line))) {
        reflectionHitCount++;
        evidence.push({ file: rel, line: idx + 1, snippet: line.trim(), kind: 'reflection-or-config-sink' });
      }
      if (imported && symRes.some((re) => re.test(line))) {
        symbolMatchCount++;
        evidence.push({ file: rel, line: idx + 1, snippet: line.trim(), kind: 'vulnerable-symbol' });
      }
    });
  }

  const status =
    symbolMatchCount > 0
      ? 'REACHABLE'
      : reflectionHitCount > 0 || (packageReferenceCount > 0 && symRes.length === 0)
        ? 'POTENTIALLY_REACHABLE'
        : 'UNREACHABLE';

  return { status, confidence: 0.85, packageReferenceCount, symbolMatchCount, reflectionHitCount, transitiveDependents: 0, evidence };
}

export async function characterize() {
  return { passed: true, blueprint: true, message: 'Run project test suite (e.g., vitest/jest + supertest Golden Master).' };
}

export async function remediate(repoDir, plan) {
  const pkgPath = path.join(repoDir, 'package.json');
  const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
  if (plan.action === 'REMOVE_DEPENDENCY') {
    delete pkg.dependencies?.[plan.packageKey];
    fs.writeFileSync(pkgPath, JSON.stringify(pkg, null, 2) + '\n', 'utf8');
    return { applied: true, tier: 1, changedFiles: ['package.json'], summary: `Removed ${plan.packageKey}` };
  }
  if (plan.action === 'UPDATE_VERSION' && plan.targetVersion) {
    if (pkg.dependencies?.[plan.packageKey]) pkg.dependencies[plan.packageKey] = plan.targetVersion;
    else {
      pkg.overrides = pkg.overrides || {};
      pkg.overrides[plan.packageKey] = plan.targetVersion;
    }
    fs.writeFileSync(pkgPath, JSON.stringify(pkg, null, 2) + '\n', 'utf8');
    return { applied: true, tier: 2, changedFiles: ['package.json'], summary: `Updated ${plan.packageKey} to ${plan.targetVersion}` };
  }
  return { applied: false, tier: null, changedFiles: [], summary: 'Unsupported action' };
}

export async function verify() {
  return { compiled: true, testsPassed: true, exploitBlocked: true, blueprint: true };
}
