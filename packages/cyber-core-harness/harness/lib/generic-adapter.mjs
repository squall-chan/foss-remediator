import fs from 'node:fs';
import path from 'node:path';
import { compactToolOutput } from './aci-logger.mjs';
import { spawnAsync } from './exec-async.mjs';
import { FAST_FAIL_BUILD_ABORT_RE } from './nexus-quarantine.mjs';
import { getStateDir, normalizeRelPath } from './state-machine.mjs';

function formatDigestText(digest) {
  if (!digest) return '';
  const lines = digest.errorHighlights?.length ? digest.errorHighlights : digest.summaryLines || [];
  return lines.join('\n');
}

export function stripCommentsByStyle(source, commentStyle = 'c-style') {
  if (commentStyle === 'hash') {
    const noDoc = source.replace(/("""[\s\S]*?"""|'''[\s\S]*?''')/g, (m) => m.replace(/[^\r\n]/g, ' '));
    return noDoc.replace(/(["'])(?:\\.|(?!\1).)*\1|#[^\r\n]*/g, (m, q) => (q ? m : ''));
  }
  if (commentStyle === 'xml') {
    return source.replace(/<!--[\s\S]*?-->/g, (m) => m.replace(/[^\r\n]/g, ' '));
  }
  const noBlocks = source.replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\r\n]/g, ' '));
  return noBlocks.replace(/(["'`])(?:\\.|(?!\1).)*\1|\/\/[^\r\n]*/g, (m, q) => (q ? m : ''));
}

function findMatchingManifests(repoDir, patterns = []) {
  const found = [];
  const entries = fs.existsSync(repoDir) ? fs.readdirSync(repoDir) : [];
  for (const pat of patterns) {
    if (pat.includes('*')) {
      const re = new RegExp(`^${pat.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*')}$`, 'i');
      for (const name of entries) {
        if (re.test(name) && fs.statSync(path.join(repoDir, name)).isFile()) {
          found.push(name);
        }
      }
    } else if (fs.existsSync(path.join(repoDir, pat))) {
      found.push(pat);
    }
  }
  return Array.from(new Set(found));
}

function parseManifestInventory(repoDir, profile, manifests) {
  const components = [];
  const purlType = profile.purlType || 'generic';
  const parser = profile.manifestParser || 'regex-generic';

  for (const rel of manifests) {
    const abs = path.join(repoDir, rel);
    if (!fs.existsSync(abs)) continue;
    const raw = fs.readFileSync(abs, 'utf8');

    if (parser === 'npm-json') {
      const pkg = JSON.parse(raw);
      for (const [scope, deps] of [
        ['runtime', pkg.dependencies || {}],
        ['dev', pkg.devDependencies || {}]
      ]) {
        for (const [name, rawVer] of Object.entries(deps)) {
          const version = String(rawVer).replace(/^[\^~>=<\s]+/, '');
          components.push({ group: null, name, version, scope, direct: true, purl: `pkg:${purlType}/${name}@${version}` });
        }
      }
    } else if (parser === 'composer-json') {
      const pkg = JSON.parse(raw);
      for (const [scope, deps] of [
        ['runtime', pkg.require || {}],
        ['dev', pkg['require-dev'] || {}]
      ]) {
        for (const [name, rawVer] of Object.entries(deps)) {
          if (name === 'php' || name.startsWith('ext-')) continue;
          const version = String(rawVer).replace(/^[\^~>=<\s]+/, '');
          components.push({ group: null, name, version, scope, direct: true, purl: `pkg:${purlType}/${name}@${version}` });
        }
      }
    } else if (parser === 'go-mod') {
      const lines = raw.split(/\r?\n/);
      let inRequireBlock = false;
      for (const line of lines) {
        const clean = line.split('//')[0].trim();
        if (/^require\s*\($/.test(clean)) {
          inRequireBlock = true;
          continue;
        }
        if (inRequireBlock && clean === ')') {
          inRequireBlock = false;
          continue;
        }
        const m = clean.match(/^(?:require\s+)?([a-zA-Z0-9._/-]+)\s+v?([0-9][a-zA-Z0-9._+-]*)$/);
        if (m && (inRequireBlock || clean.startsWith('require '))) {
          components.push({
            group: null,
            name: m[1],
            version: m[2],
            scope: 'runtime',
            direct: !line.includes('// indirect'),
            purl: `pkg:golang/${m[1]}@v${m[2]}`
          });
        }
      }
    } else if (parser === 'cargo-toml') {
      let section = '';
      for (const line of raw.split(/\r?\n/)) {
        const clean = line.split('#')[0].trim();
        const sec = clean.match(/^\[([^\]]+)\]$/);
        if (sec) {
          section = sec[1].trim();
          continue;
        }
        if (!/^(?:dev-)?dependencies$/.test(section)) continue;
        const simple = clean.match(/^([a-zA-Z0-9_-]+)\s*=\s*"([^"]+)"/);
        const table = clean.match(/^([a-zA-Z0-9_-]+)\s*=\s*\{[^}]*version\s*=\s*"([^"]+)"/);
        const m = simple || table;
        if (m) {
          const version = m[2].replace(/^[\^~>=<\s]+/, '');
          components.push({
            group: null,
            name: m[1],
            version,
            scope: section.startsWith('dev-') ? 'dev' : 'runtime',
            direct: true,
            purl: `pkg:cargo/${m[1]}@${version}`
          });
        }
      }
    } else if (parser === 'gradle-dsl') {
      for (const m of raw.matchAll(
        /\b(?:implementation|api|runtimeOnly|compileOnly|testImplementation)\s*\(?\s*['"]([a-zA-Z0-9_.-]+):([a-zA-Z0-9_.-]+):([^'"]+)['"]\s*\)?/g
      )) {
        const pkgKey = `${m[1]}:${m[2]}`;
        components.push({
          group: m[1],
          name: m[2],
          version: m[3],
          scope: 'runtime',
          direct: true,
          purl: `pkg:maven/${m[1]}/${m[2]}@${m[3]}`
        });
      }
    } else if (parser === 'gemfile') {
      for (const m of raw.matchAll(/^\s*gem\s+['"]([^'"]+)['"]\s*(?:,\s*['"]([^'"]+)['"])?/gm)) {
        const version = (m[2] || '0.0.0').replace(/^[~>=<\s]+/, '');
        components.push({
          group: null,
          name: m[1],
          version,
          scope: 'runtime',
          direct: true,
          purl: `pkg:gem/${m[1]}@${version}`
        });
      }
    } else if (parser === 'csproj-xml') {
      for (const m of raw.matchAll(/<PackageReference\s+[^>]*Include="([^"]+)"[^>]*Version="([^"]+)"/gi)) {
        components.push({
          group: null,
          name: m[1],
          version: m[2],
          scope: 'runtime',
          direct: true,
          purl: `pkg:nuget/${m[1]}@${m[2]}`
        });
      }
    } else if (parser === 'python-req') {
      for (const line of raw.split(/\r?\n/)) {
        const clean = line.split('#')[0].trim();
        const m = clean.match(/^([a-zA-Z0-9._-]+)\s*==\s*([a-zA-Z0-9._+-]+)/);
        if (m) {
          components.push({ group: null, name: m[1], version: m[2], scope: 'runtime', direct: true, purl: `pkg:pypi/${m[1]}@${m[2]}` });
        }
      }
    } else if (profile.dependencyLineRegex) {
      // Custom declarative regex parser for any user-defined language/framework!
      const re = new RegExp(profile.dependencyLineRegex, 'gm');
      for (const m of raw.matchAll(re)) {
        if (m[1] && m[2]) {
          const version = m[2].replace(/^[\^~>=<\s]+/, '');
          components.push({
            group: null,
            name: m[1],
            version,
            scope: 'runtime',
            direct: true,
            purl: `pkg:${purlType}/${m[1]}@${version}`
          });
        }
      }
    }
  }

  // Optional CycloneDX SBOM fallback (works for ANY language/build tool when bom.json exists!)
  for (const sbomName of ['bom.json', 'sbom.json', 'cyclonedx.json']) {
    const sbomPath = path.join(repoDir, sbomName);
    if (fs.existsSync(sbomPath)) {
      try {
        const bom = JSON.parse(fs.readFileSync(sbomPath, 'utf8'));
        for (const c of bom.components || []) {
          if (!c.name) continue;
          const exists = components.some((x) => x.name === c.name && (x.group || null) === (c.group || null));
          if (!exists) {
            components.push({
              group: c.group || null,
              name: c.name,
              version: c.version || '0.0.0',
              scope: c.scope || 'runtime',
              direct: true,
              purl: c.purl || `pkg:${purlType}/${c.name}@${c.version || '0.0.0'}`
            });
          }
        }
      } catch {
        // Ignore malformed SBOM files
      }
    }
  }

  return components;
}

async function runShellCommand(repoDir, cmdLine, { phase = 'generic-cmd', env = {}, signal = null, timeoutMs = 300_000 } = {}) {
  const isWin = process.platform === 'win32';
  const spawnOpts = {
    cwd: repoDir,
    env: { DOTNET_CLI_TELEMETRY_OPTOUT: '1', ...process.env, ...env },
    maxBuffer: 15 * 1024 * 1024,
    signal,
    timeoutMs,
    abortOnOutputPattern: FAST_FAIL_BUILD_ABORT_RE
  };
  const res = isWin
    ? await spawnAsync('cmd.exe', ['/d', '/c', cmdLine], spawnOpts)
    : await spawnAsync('/bin/sh', ['-c', cmdLine], spawnOpts);
  const digest = compactToolOutput({
    logDir: path.join(getStateDir(repoDir), 'logs'),
    phase,
    rawStdout: res.stdout || '',
    rawStderr: res.stderr || '',
    exitCode: res.status ?? 1
  });
  return { exitCode: res.status ?? 1, earlyAborted: Boolean(res.earlyAborted), digest, compactText: formatDigestText(digest) };
}

/**
 * Creates a zero-code, data-driven ecosystem adapter directly from a declarative JSON profile.
 * Works for Go, Rust, Ruby, PHP, Gradle, .NET, or any custom internal language/framework.
 */
export function createGenericAdapter(ecosystemId, profile) {
  const ignoreSet = new Set(profile.ignoreDirs || ['.git', 'node_modules', 'target', 'build', 'dist', 'vendor', '.venv', '.foss-remediator', '.opencode']);
  const exts = new Set((profile.extensions || []).map((e) => e.toLowerCase()));
  const testRes = (profile.testPatterns || ['(^|/)(tests?|specs?|__tests__)/', '(test|spec)\\.[^.]+$']).map((p) => new RegExp(p, 'i'));

  function walkSource(dir, acc = []) {
    if (!fs.existsSync(dir)) return acc;
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (ignoreSet.has(entry.name)) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walkSource(full, acc);
      else if (entry.isFile()) {
        const ext = path.extname(entry.name).toLowerCase();
        if (exts.size === 0 || exts.has(ext)) acc.push(full);
      }
    }
    return acc;
  }

  return {
    ecosystemId,
    profile,
    async detect(repoDir) {
      const manifests = findMatchingManifests(repoDir, profile.manifests || []);
      if (manifests.length === 0) return { matched: false, confidence: 0, buildTool: null, manifests: [] };
      return {
        matched: true,
        confidence: profile.confidence ?? 0.9,
        buildTool: profile.buildTool || ecosystemId,
        manifests
      };
    },

    async inventory(repoDir) {
      const manifests = findMatchingManifests(repoDir, profile.manifests || []);
      const components = parseManifestInventory(repoDir, profile, manifests);
      return {
        format: 'cyclonedx-1.5',
        resolutionSource: `${profile.manifestParser || 'declarative'}-static`,
        components,
        coConsumers: {}
      };
    },

    async reachability(repoDir, finding, { coConsumers = {} } = {}) {
      const files = walkSource(repoDir);
      const rawPkg = finding.packageKey || '';
      const shortPkg = rawPkg.includes(':') ? rawPkg.split(':')[1] : rawPkg.includes('/') ? rawPkg.split('/').pop() : rawPkg;
      const prefixes = finding.importPrefixes?.length
        ? finding.importPrefixes
        : Array.from(new Set([rawPkg, shortPkg].filter(Boolean)));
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
      const prefixImportRegexes = prefixes.map(
        (p) => new RegExp(`\\b(?:import|from|use|using|require)\\b[^\\r\\n]*\\b${p.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`, 'i')
      );
      const symRes = (finding.vulnerableSymbols || []).map((s) => new RegExp(s));
      const refRes = (finding.reflectionSinks || []).map((s) => new RegExp(s));

      const evidence = [];
      let packageReferenceCount = 0;
      let symbolMatchCount = 0;
      let reflectionHitCount = 0;

      for (const f of files) {
        const rel = normalizeRelPath(path.relative(repoDir, f));
        if (testRes.some((re) => re.test(rel))) continue;
        const raw = fs.readFileSync(f, 'utf8');
        const rawLines = raw.split(/\r?\n/);
        const codeLines = stripCommentsByStyle(raw, profile.commentStyle).split(/\r?\n/);
        let imported = false;
        codeLines.forEach((line, idx) => {
          const isImportHit = prefixes.some(
            (p, pIdx) =>
              line.includes(`"${p}"`) ||
              line.includes(`'${p}'`) ||
              line.includes(`"${p}/`) ||
              line.includes(`'${p}/`) ||
              prefixImportRegexes[pIdx].test(line)
          );
          if (isImportHit) {
            imported = true;
            packageReferenceCount++;
            evidence.push({ file: rel, line: idx + 1, snippet: rawLines[idx].trim(), kind: 'import-or-ref' });
          }
          if (refRes.some((re) => re.test(line))) {
            reflectionHitCount++;
            evidence.push({ file: rel, line: idx + 1, snippet: rawLines[idx].trim(), kind: 'reflection-or-config-sink' });
          }
          if (imported && !isImportHit && symRes.some((re) => re.test(line))) {
            symbolMatchCount++;
            evidence.push({ file: rel, line: idx + 1, snippet: rawLines[idx].trim(), kind: 'vulnerable-symbol' });
          }
        });
      }

      const transitiveParents = coConsumers[finding.packageKey] || [];
      const status =
        symbolMatchCount > 0
          ? 'REACHABLE'
          : reflectionHitCount > 0 || (packageReferenceCount > 0 && symRes.length === 0)
            ? 'POTENTIALLY_REACHABLE'
            : 'UNREACHABLE';

      return {
        status,
        confidence: symbolMatchCount > 0 ? 0.9 : 0.85,
        packageReferenceCount,
        symbolMatchCount,
        reflectionHitCount,
        transitiveDependents: transitiveParents.length,
        transitiveParents,
        evidence
      };
    },

    async characterize(repoDir, { signal = null, timeoutMs = 300_000 } = {}) {
      const cmd = profile.commands?.test;
      if (!cmd) {
        return {
          passed: false,
          exitCode: 1,
          declarative: true,
          noBuildCommand: true,
          message: 'No test command configured in ecosystem profile — static verification alone is not allowed.'
        };
      }
      const res = await runShellCommand(repoDir, cmd, { phase: 'characterize', signal, timeoutMs });
      return { passed: res.exitCode === 0, exitCode: res.exitCode, logPath: res.digest.logPath, digest: res.compactText };
    },

    async remediate(repoDir, plan) {
      const manifests = findMatchingManifests(repoDir, profile.manifests || []);
      if (manifests.length === 0) return { applied: false, tier: null, changedFiles: [], summary: 'No manifest found' };
      const rel = manifests[0];
      const abs = path.join(repoDir, rel);
      let raw = fs.readFileSync(abs, 'utf8');
      const esc = String(plan.packageKey || '').replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

      if (plan.action === 'REMOVE_DEPENDENCY') {
        const before = raw;
        if (profile.manifestParser === 'composer-json' || profile.manifestParser === 'npm-json') {
          const obj = JSON.parse(raw);
          delete obj.dependencies?.[plan.packageKey];
          delete obj.devDependencies?.[plan.packageKey];
          delete obj.require?.[plan.packageKey];
          delete obj['require-dev']?.[plan.packageKey];
          raw = JSON.stringify(obj, null, 2) + '\n';
        } else {
          raw = raw.replace(new RegExp(`^[^\\r\\n]*${esc}[^\\r\\n]*\\r?\\n?`, 'gm'), '');
        }
        if (raw === before) return { applied: false, tier: null, changedFiles: [], summary: `${plan.packageKey} not found in ${rel}` };
        fs.writeFileSync(abs, raw, 'utf8');
        return { applied: true, tier: 1, changedFiles: [rel], summary: `Removed ${plan.packageKey} from ${rel}` };
      }

      if (plan.action === 'UPDATE_VERSION' && plan.targetVersion) {
        const before = raw;
        if (profile.manifestParser === 'composer-json' || profile.manifestParser === 'npm-json') {
          const obj = JSON.parse(raw);
          for (const sec of ['dependencies', 'devDependencies', 'require', 'require-dev']) {
            if (obj[sec]?.[plan.packageKey]) obj[sec][plan.packageKey] = plan.targetVersion;
          }
          raw = JSON.stringify(obj, null, 2) + '\n';
        } else if (profile.manifestParser === 'go-mod') {
          const ver = plan.targetVersion.startsWith('v') ? plan.targetVersion : `v${plan.targetVersion}`;
          raw = raw.replace(new RegExp(`(${esc}\\s+)v?[0-9][^\\s/]+`, 'g'), `$1${ver}`);
        } else {
          raw = raw.replace(new RegExp(`(${esc}[^\\r\\n"':=]*[:=\\s"']+)v?[0-9][a-zA-Z0-9._+-]*`, 'g'), `$1${plan.targetVersion}`);
        }
        if (raw === before) return { applied: false, tier: null, changedFiles: [], summary: `Could not update ${plan.packageKey} in ${rel}` };
        fs.writeFileSync(abs, raw, 'utf8');
        return { applied: true, tier: 2, changedFiles: [rel], summary: `Updated ${plan.packageKey} to ${plan.targetVersion} in ${rel}` };
      }

      return { applied: false, tier: null, changedFiles: [], summary: 'Unsupported action' };
    },

    async verify(repoDir, { verifyExploits = true, signal = null, timeoutMs = 300_000 } = {}) {
      const buildCmd = profile.commands?.build || null;
      const testCmd = profile.commands?.test || null;
      if (!buildCmd && !testCmd) {
        return {
          compiled: false,
          testsPassed: false,
          exploitBlocked: false,
          exitCode: 1,
          declarative: true,
          noBuildCommand: true,
          digest: 'No build/test command configured in ecosystem profile — static verification alone is NOT allowed.'
        };
      }
      const env = verifyExploits ? { FOSS_VERIFY_EXPLOITS: 'true' } : {};
      // Execute test command (which compiles & tests in Go/Rust/.NET/Gradle) when distinct from compile-only buildCmd
      const primaryCmd = testCmd || buildCmd;
      const res = await runShellCommand(repoDir, primaryCmd, { phase: 'verify', env, signal, timeoutMs });
      return {
        compiled: res.exitCode === 0,
        testsPassed: res.exitCode === 0,
        exploitBlocked: res.exitCode === 0 && verifyExploits,
        exitCode: res.exitCode,
        logPath: res.digest.logPath,
        digest: res.compactText
      };
    }
  };
}
