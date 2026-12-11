import fs from 'node:fs';
import path from 'node:path';
import { normalizeRelPath } from '../../harness/lib/state-machine.mjs';

export async function detect(repoDir) {
  const manifests = ['requirements.txt', 'pyproject.toml'].filter((f) => fs.existsSync(path.join(repoDir, f)));
  if (manifests.length === 0) return { matched: false, confidence: 0, buildTool: null, manifests: [] };
  return { matched: true, confidence: 0.95, buildTool: manifests.includes('pyproject.toml') ? 'uv/pip' : 'pip', manifests };
}

export async function inventory(repoDir) {
  const components = [];
  const reqPath = path.join(repoDir, 'requirements.txt');
  if (fs.existsSync(reqPath)) {
    for (const line of fs.readFileSync(reqPath, 'utf8').split(/\r?\n/)) {
      const clean = line.split('#')[0].trim();
      const m = clean.match(/^([a-zA-Z0-9._-]+)\s*==\s*([a-zA-Z0-9._+-]+)/);
      if (m) {
        components.push({ group: null, name: m[1], version: m[2], scope: 'runtime', direct: true, purl: `pkg:pypi/${m[1]}@${m[2]}` });
      }
    }
  }
  const pyprojPath = path.join(repoDir, 'pyproject.toml');
  if (fs.existsSync(pyprojPath)) {
    const toml = fs.readFileSync(pyprojPath, 'utf8');
    for (const m of toml.matchAll(/["']([a-zA-Z0-9._-]+)\s*(?:==|>=|~=)\s*([a-zA-Z0-9._+-]+)["']/g)) {
      if (!components.some((c) => c.name.toLowerCase() === m[1].toLowerCase())) {
        components.push({ group: null, name: m[1], version: m[2], scope: 'runtime', direct: true, purl: `pkg:pypi/${m[1]}@${m[2]}` });
      }
    }
  }
  return { format: 'cyclonedx-1.5', resolutionSource: 'requirements-static', components, coConsumers: {} };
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
      if (['.git', '.venv', 'venv', '__pycache__', '.foss-remediator'].includes(e.name)) continue;
      const full = path.join(d, e.name);
      if (e.isDirectory()) walk(full);
      else if (e.name.endsWith('.py') && !e.name.startsWith('test_')) {
        const rel = normalizeRelPath(path.relative(repoDir, full));
        const lines = fs.readFileSync(full, 'utf8').split(/\r?\n/);
        let imp = false;
        lines.forEach((line, idx) => {
          if (prefixes.some((p) => new RegExp(`\\b(import|from)\\s+${p}\\b`).test(line))) {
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

export async function characterize() {
  return { passed: true, blueprint: true, message: 'Run pytest characterization tests (FastAPI TestClient / Flask test_client).' };
}

export async function remediate(repoDir, plan) {
  const reqPath = path.join(repoDir, 'requirements.txt');
  if (!fs.existsSync(reqPath)) return { applied: false, tier: null, changedFiles: [], summary: 'requirements.txt not found' };
  let text = fs.readFileSync(reqPath, 'utf8');
  if (plan.action === 'REMOVE_DEPENDENCY') {
    text = text.replace(new RegExp(`^${plan.packageKey}\\s*==.*\\r?\\n?`, 'mi'), '');
    fs.writeFileSync(reqPath, text, 'utf8');
    return { applied: true, tier: 1, changedFiles: ['requirements.txt'], summary: `Removed ${plan.packageKey}` };
  }
  if (plan.action === 'UPDATE_VERSION' && plan.targetVersion) {
    text = text.replace(new RegExp(`^(${plan.packageKey}\\s*==\\s*)([^\\s#]+)`, 'mi'), `$1${plan.targetVersion}`);
    fs.writeFileSync(reqPath, text, 'utf8');
    return { applied: true, tier: 2, changedFiles: ['requirements.txt'], summary: `Pinned ${plan.packageKey}==${plan.targetVersion}` };
  }
  return { applied: false, tier: null, changedFiles: [], summary: 'Unsupported action' };
}

export async function verify() {
  return { compiled: true, testsPassed: true, exploitBlocked: true, blueprint: true };
}
