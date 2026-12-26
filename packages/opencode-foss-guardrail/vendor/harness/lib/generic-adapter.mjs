import fs from 'node:fs';
import path from 'node:path';
import { compactToolOutput } from './aci-logger.mjs';
import { buildGenericToolchainAcceleration } from './build-accelerator.mjs';
import { resolveAdaptiveBuildTimeoutMs, spawnAsync } from './exec-async.mjs';
import { estimateTokensFromText, selectModelForTask } from './inference-router.mjs';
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
      // Also parse go.sum for transitive locked Go modules
      const goSumPath = path.join(repoDir, 'go.sum');
      if (fs.existsSync(goSumPath)) {
        const seenGo = new Set(components.map((c) => c.name));
        for (const sumLine of fs.readFileSync(goSumPath, 'utf8').split(/\r?\n/)) {
          const sm = sumLine.trim().match(/^([a-zA-Z0-9._/-]+)\s+v([0-9][a-zA-Z0-9._+-]*?)(?:\/go\.mod)?\s+/);
          if (sm && !seenGo.has(sm[1])) {
            seenGo.add(sm[1]);
            components.push({
              group: null,
              name: sm[1],
              version: sm[2],
              scope: 'transitive',
              direct: false,
              purl: `pkg:golang/${sm[1]}@v${sm[2]}`
            });
          }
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
      // Also parse Cargo.lock for transitive locked crates
      const cargoLockPath = path.join(repoDir, 'Cargo.lock');
      if (fs.existsSync(cargoLockPath)) {
        const seenCrates = new Set(components.map((c) => c.name));
        for (const block of fs.readFileSync(cargoLockPath, 'utf8').split(/^\[\[package\]\]/m).slice(1)) {
          const cn = block.match(/^\s*name\s*=\s*"([^"]+)"/m)?.[1];
          const cv = block.match(/^\s*version\s*=\s*"([^"]+)"/m)?.[1];
          if (cn && cv && !seenCrates.has(cn)) {
            seenCrates.add(cn);
            components.push({
              group: null,
              name: cn,
              version: cv,
              scope: 'transitive',
              direct: false,
              purl: `pkg:cargo/${cn}@${cv}`
            });
          }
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
    } else if (parser === 'regex-kv') {
      const re = profile.dependencyLineRegex
        ? new RegExp(profile.dependencyLineRegex, 'gm')
        : /^\s*["']?([a-zA-Z0-9_.:/@-]+)["']?\s*(?:==|:=|=|:)\s*["']?v?([0-9][a-zA-Z0-9._+-]*)["']?/gm;
      for (const m of raw.matchAll(re)) {
        if (m[1] && m[2]) {
          components.push({
            group: m[1].includes(':') ? m[1].split(':')[0] : null,
            name: m[1].includes(':') ? m[1].split(':')[1] : m[1],
            version: m[2].replace(/^[\^~>=<\s]+/, ''),
            scope: 'runtime',
            direct: true,
            purl: `pkg:${purlType}/${m[1]}@${m[2]}`
          });
        }
      }
    } else if (parser === 'xml-regex') {
      const re = profile.dependencyLineRegex
        ? new RegExp(profile.dependencyLineRegex, 'gm')
        : /<(?:dependency|package|PackageReference|PackageVersion)\s+[^>]*?(?:name|Include|id)="([^"]+)"[^>]*?version="([^"]+)"/gi;
      for (const m of raw.matchAll(re)) {
        if (m[1] && m[2]) {
          components.push({
            group: null,
            name: m[1],
            version: m[2],
            scope: 'runtime',
            direct: true,
            purl: `pkg:${purlType}/${m[1]}@${m[2]}`
          });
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

async function runShellCommand(
  repoDir,
  cmdLine,
  { phase = 'generic-cmd', ecosystem = 'default', env = {}, runtimeEnv = null, activeWorkers = 1, offline = false, signal = null, timeoutMs = null } = {}
) {
  const adaptive = resolveAdaptiveBuildTimeoutMs({ ecosystem, phase: 'build', requestedTimeoutMs: timeoutMs });
  const accel = buildGenericToolchainAcceleration({ ecosystem, cmdLine, repoDir, activeWorkers, offline });
  const isWin = process.platform === 'win32';
  const spawnOpts = {
    cwd: repoDir,
    env: { ...accel.extraEnv, ...process.env, ...(runtimeEnv || {}), ...env },
    maxBuffer: 15 * 1024 * 1024,
    signal,
    timeoutMs: adaptive.timeoutMs,
    idleTimeoutMs: adaptive.idleTimeoutMs,
    maxTimeoutMs: adaptive.maxTimeoutMs,
    abortOnOutputPattern: FAST_FAIL_BUILD_ABORT_RE
  };
  const res = isWin
    ? await spawnAsync('cmd.exe', ['/d', '/c', accel.cmdLine], spawnOpts)
    : await spawnAsync('/bin/sh', ['-c', accel.cmdLine], spawnOpts);
  const digest = compactToolOutput({
    logDir: path.join(getStateDir(repoDir), 'logs'),
    phase,
    rawStdout: res.stdout || '',
    rawStderr: res.stderr || '',
    exitCode: res.status ?? 1
  });
  return { exitCode: res.status ?? 1, timedOut: Boolean(res.timedOut), earlyAborted: Boolean(res.earlyAborted), digest, compactText: formatDigestText(digest) };
}

/**
 * Creates a zero-code, data-driven ecosystem adapter directly from a declarative JSON profile.
 * Works for Go, Rust, Ruby, PHP, Gradle, .NET, or any custom internal language/framework.
 */
export function createGenericAdapter(ecosystemId, profile) {
  const ignoreSet = new Set(profile.ignoreDirs || ['.git', 'node_modules', 'target', 'build', 'dist', 'vendor', '.venv', '.foss-remediator', '.opencode']);
  const exts = new Set((profile.extensions || profile.codeExtensions || []).map((e) => e.toLowerCase()));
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
      const hasLockfileComponents = components.some((c) => c.direct === false);
      const resolutionSource =
        profile.manifestParser === 'go-mod' && hasLockfileComponents
          ? 'go-sum-lockfile'
          : profile.manifestParser === 'cargo-toml' && hasLockfileComponents
            ? 'cargo-lockfile'
            : `${profile.manifestParser || 'declarative'}-static`;
      return {
        format: 'cyclonedx-1.5',
        resolutionSource,
        components,
        coConsumers: {}
      };
    },

    async reachability(repoDir, finding, { coConsumers = {}, scanContext = null } = {}) {
      const files = scanContext
        ? scanContext.getOrCompute(`__generic_reach_files__::${ecosystemId}`, () => walkSource(repoDir))
        : walkSource(repoDir);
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
        let rawLines;
        let codeLines;
        if (scanContext) {
          rawLines = scanContext.getLines(rel) || [];
          codeLines = scanContext.getStrippedLines(rel, path.extname(f).toLowerCase()) || rawLines;
        } else {
          const raw = fs.readFileSync(f, 'utf8');
          rawLines = raw.split(/\r?\n/);
          codeLines = stripCommentsByStyle(raw, profile.commentStyle).split(/\r?\n/);
        }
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
      // Fail-closed reachability (Principle #3): never mark transitive dependencies or referenced uncataloged CVEs as UNREACHABLE!
      const status =
        symbolMatchCount > 0
          ? 'REACHABLE'
          : reflectionHitCount > 0 || (packageReferenceCount > 0 && symRes.length === 0) || transitiveParents.length > 0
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

    async characterize(repoDir, { activeWorkers = 1, offline = false, runtimeEnv = null, extraGradleArgs = null, extraBuildArgs = null, signal = null, timeoutMs = null } = {}) {
      const baseCmd = profile.commands?.test;
      if (!baseCmd) {
        return {
          passed: false,
          exitCode: 1,
          declarative: true,
          noBuildCommand: true,
          message: 'No test command configured in ecosystem profile — static verification alone is not allowed.'
        };
      }
      const appendedArgs = [
        ...(ecosystemId === 'java-gradle' && Array.isArray(extraGradleArgs) ? extraGradleArgs : []),
        ...(Array.isArray(extraBuildArgs) ? extraBuildArgs : [])
      ];
      const cmd = appendedArgs.length > 0 ? `${baseCmd} ${appendedArgs.map((a) => (/\s/.test(a) ? `"${a}"` : a)).join(' ')}` : baseCmd;
      const res = await runShellCommand(repoDir, cmd, { phase: 'characterize', ecosystem: ecosystemId, activeWorkers, offline, runtimeEnv, signal, timeoutMs });
      return { passed: res.exitCode === 0, exitCode: res.exitCode, timedOut: Boolean(res.timedOut), logPath: res.digest.logPath, digest: res.compactText };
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
        } else if (profile.manifestParser === 'cargo-toml') {
          // Handle both simple (`serde = "1.0.100"`) and inline-table (`serde = { version = "1.0.100", features = [...] }`) Cargo.toml entries!
          const inlineRe = new RegExp(`(${esc}\\s*=\\s*\\{[^\\r\\n}]*?version\\s*=\\s*["'])([^"']+)(["'])`, 'g');
          if (inlineRe.test(raw)) {
            raw = raw.replace(inlineRe, `$1${plan.targetVersion}$3`);
          } else {
            raw = raw.replace(new RegExp(`(${esc}\\s*=\\s*["'])([^"']+)(["'])`, 'g'), `$1${plan.targetVersion}$3`);
          }
        } else {
          raw = raw.replace(new RegExp(`(${esc}[^\\r\\n"':=]*[:=\\s"']+)v?[0-9][a-zA-Z0-9._+-]*`, 'g'), `$1${plan.targetVersion}`);
        }
        if (raw === before) return { applied: false, tier: null, changedFiles: [], summary: `Could not update ${plan.packageKey} in ${rel}` };
        fs.writeFileSync(abs, raw, 'utf8');
        return { applied: true, tier: 2, changedFiles: [rel], summary: `Updated ${plan.packageKey} to ${plan.targetVersion} in ${rel}` };
      }

      return { applied: false, tier: null, changedFiles: [], summary: 'Unsupported action' };
    },

    async verify(repoDir, { verifyExploits = true, activeWorkers = 1, offline = false, runtimeEnv = null, extraTestArgs = null, extraGradleArgs = null, extraBuildArgs = null, signal = null, timeoutMs = null } = {}) {
      const extraSuffix = [
        ...(ecosystemId === 'java-gradle' && Array.isArray(extraGradleArgs) ? extraGradleArgs : []),
        ...(Array.isArray(extraBuildArgs) ? extraBuildArgs : [])
      ]
        .map((a) => (/\s/.test(a) ? `"${a}"` : a))
        .join(' ');
      const buildCmd = profile.commands?.build
        ? extraSuffix
          ? `${profile.commands.build} ${extraSuffix}`
          : profile.commands.build
        : null;
      const testCmd = profile.commands?.test
        ? extraSuffix
          ? `${profile.commands.test} ${extraSuffix}`
          : profile.commands.test
        : null;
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
      const baseCmd = testCmd || buildCmd;
      const safeExtraStr =
        Array.isArray(extraTestArgs) && extraTestArgs.length > 0
          ? ' ' +
            extraTestArgs
              .map((a) => (/[\s&|()]/.test(String(a)) ? `"${String(a).replace(/"/g, '\\"')}"` : String(a)))
              .join(' ')
          : '';
      const primaryCmd = `${baseCmd}${safeExtraStr}`;
      const res = await runShellCommand(repoDir, primaryCmd, { phase: 'verify', ecosystem: ecosystemId, env, runtimeEnv, activeWorkers, offline, signal, timeoutMs });
      // Require >= 1 actual exploit/removal proof test in repo before asserting exploitBlocked: true
      let hasExploitProofTest = false;
      if (verifyExploits && res.exitCode === 0) {
        const exts = new Set((profile.extensions || profile.codeExtensions || []).map((e) => e.toLowerCase()));
        const walkTestCheck = (d) => {
          if (hasExploitProofTest || !fs.existsSync(d)) return;
          for (const e of fs.readdirSync(d, { withFileTypes: true })) {
            if (['.git', 'node_modules', 'target', 'vendor', '.foss-remediator', 'bin', 'obj'].includes(e.name)) continue;
            const full = path.join(d, e.name);
            if (e.isDirectory()) walkTestCheck(full);
            else if (exts.size === 0 || exts.has(path.extname(e.name).toLowerCase())) {
              const rel = normalizeRelPath(path.relative(repoDir, full));
              if (/(?:test|spec)/i.test(rel)) {
                try {
                  if (/FOSS_VERIFY_EXPLOITS|FOSS_VERIFY_REMOVED|foss\.verify\.(?:exploits|removed)/i.test(fs.readFileSync(full, 'utf8'))) {
                    hasExploitProofTest = true;
                    return;
                  }
                } catch {
                  // ignore
                }
              }
            }
          }
        };
        walkTestCheck(repoDir);
      }
      return {
        compiled: res.exitCode === 0,
        testsPassed: res.exitCode === 0,
        timedOut: Boolean(res.timedOut),
        exploitBlocked: Boolean(res.exitCode === 0 && hasExploitProofTest),
        exitCode: res.exitCode,
        logPath: res.digest.logPath,
        digest: res.compactText
      };
    }
  };
}

const FORBIDDEN_ECOSYSTEM_CMD_RE = /(?:^|[\s"'])(-DskipTests|-Dmaven\.test\.skip|--no-verify)\b|\b(?:rm\s+-rf|curl\s+[^|\n]*\|\s*(?:sh|bash)|wget\s+[^|\n]*\|\s*(?:sh|bash)|powershell\s+-enc|eval\s*\()\b|[;`]|\$\(/i;

/**
 * Deterministic Safety Sensor for exotic legacy `.foss-remediator/ecosystem.json` onboarding
 * (Wave 4 C->I #10b): rejects GR-003 test-skip flags, shell injection, path traversal, or
 * missing required fields before probing or writing to disk.
 */
export function validateEcosystemConfigCandidate(config = {}) {
  const violations = [];
  if (!config || typeof config !== 'object' || Array.isArray(config)) {
    return { valid: false, violations: ['Ecosystem config must be a JSON object.'] };
  }
  if (!config.id || !/^[a-z0-9][a-z0-9._-]{1,40}$/i.test(String(config.id))) {
    violations.push('INVALID_ID: ecosystem.json requires alphanumeric id (e.g. "java-ant", "scala-sbt", "cpp-cmake").');
  }
  const manifests = Array.isArray(config.manifests) ? config.manifests : [];
  if (manifests.length === 0) {
    violations.push('MISSING_MANIFESTS: ecosystem.json must declare at least 1 manifest filename.');
  }
  for (const m of manifests) {
    if (String(m).includes('..') || path.isAbsolute(String(m))) {
      violations.push(`UNSAFE_MANIFEST_PATH: "${m}" must be a relative filename/glob.`);
    }
  }
  const cmds = config.commands || {};
  if (!cmds.test && !cmds.build) {
    violations.push('MISSING_BUILD_OR_TEST_CMD: STOP-003 requires a real native build or test command.');
  }
  for (const [k, v] of Object.entries(cmds)) {
    if (!v) continue;
    if (FORBIDDEN_ECOSYSTEM_CMD_RE.test(String(v))) {
      violations.push(`FORBIDDEN_CMD_${k.toUpperCase()}: command contains blocked GR-003 flag or shell metacharacters.`);
    }
  }
  return { valid: violations.length === 0, violations };
}

/**
 * Validated Exotic Legacy `ecosystem.json` Onboarder (Wave 4 C->I #10b):
 * Inspects legacy build files (Ant `build.xml`, SBT `build.sbt`, CMake `CMakeLists.txt`,
 * Bazel `BUILD.bazel`, `Makefile`), optionally invokes Tier-1 Flash `onboarderCallback`,
 * validates via `validateEcosystemConfigCandidate`, probes `inventory()` safely BEFORE
 * writing `.foss-remediator/ecosystem.json`!
 */
export async function synthesizeAndProbeEcosystemConfig({
  repoDir,
  candidateConfig = null,
  onboarderCallback = null,
  ledger = null,
  probeInventory = true,
  writeConfig = true
} = {}) {
  const absRepo = path.resolve(repoDir);
  const legacyHints = [];
  const topFiles = fs.existsSync(absRepo)
    ? fs.readdirSync(absRepo, { withFileTypes: true }).filter((e) => e.isFile()).map((e) => e.name)
    : [];
  const interesting = topFiles.filter((f) =>
    /^(?:build\.xml|ivy\.xml|build\.sbt|CMakeLists\.txt|BUILD(?:\.bazel)?|WORKSPACE|Makefile|meson\.build|stack\.yaml|mix\.exs|pubspec\.yaml)$/i.test(f)
  );
  for (const fname of interesting.slice(0, 4)) {
    try {
      const content = fs.readFileSync(path.join(absRepo, fname), 'utf8').slice(0, 1200);
      legacyHints.push({ file: fname, excerpt: content });
    } catch {
      // ignore
    }
  }

  const compactPromptDigest = [
    `[LEGACY ECOSYSTEM ONBOARDER — STATIC PREFIX]`,
    `Role: Tier-1 build-system engineer synthesizing a declarative .foss-remediator/ecosystem.json profile for a legacy repository.`,
    `Hard Safety Sensor: Must include id, manifests[], codeExtensions[], manifestParser, and real native commands.test/build (ZERO -DskipTests, --no-verify, shell pipes, or path traversal).`,
    `Output Contract: Return strict JSON { "id", "name", "manifests": [...], "codeExtensions": [...], "manifestParser": "regex-kv|xml-regex|npm-json|composer-json|go-mod", "commands": { "build": "...", "test": "..." } }.`,
    `--- VOLATILE LEGACY REPO FILES ---`,
    `Top-Level Files: ${topFiles.slice(0, 25).join(', ') || 'none'}`,
    ...legacyHints.map((h) => `### ${h.file}\n${h.excerpt}`)
  ].join('\n');

  const modelRouting = selectModelForTask({ component: 'ecosystem_onboarding' });
  let cfg = candidateConfig;
  let llmUsed = false;
  let latencyMs = 0;

  if (!cfg && typeof onboarderCallback === 'function') {
    llmUsed = true;
    const t0 = Date.now();
    cfg = await onboarderCallback({ repoDir: absRepo, topFiles, legacyHints, compactPromptDigest }, { modelRouting });
    latencyMs = Date.now() - t0;
  }

  const check = validateEcosystemConfigCandidate(cfg);
  if (!check.valid) {
    if (llmUsed && ledger && typeof ledger.recordLlmInvocation === 'function') {
      try {
        ledger.recordLlmInvocation({
          component: 'ecosystem_onboarding',
          modelTier: modelRouting.tier,
          modelName: modelRouting.model,
          promptTokens: cfg?.usage?.promptTokens ?? estimateTokensFromText(compactPromptDigest),
          cachedTokens: cfg?.usage?.cachedTokens ?? 0,
          completionTokens: cfg?.usage?.completionTokens ?? estimateTokensFromText(JSON.stringify(cfg || {})),
          latencyMs,
          succeeded: false,
          outcomeCode: 'CONFIG_SAFETY_REJECTED'
        });
      } catch {
        // non-fatal
      }
    }
    return {
      onboarded: false,
      validated: false,
      violations: check.violations,
      modelRouting,
      compactPromptDigest
    };
  }

  let probedDependencies = null;
  if (probeInventory) {
    const adapter = createGenericAdapter(cfg.id, cfg);
    const inv = await adapter.inventory(absRepo);
    const comps = Array.isArray(inv?.components) ? inv.components : Array.isArray(inv?.dependencies) ? inv.dependencies : [];
    probedDependencies = comps.length;
  }

  let savedPath = null;
  if (writeConfig) {
    const stateDir = getStateDir(absRepo);
    fs.mkdirSync(stateDir, { recursive: true });
    savedPath = path.join(stateDir, 'ecosystem.json');
    fs.writeFileSync(savedPath, JSON.stringify(cfg, null, 2) + '\n', 'utf8');
  }

  if (llmUsed && ledger && typeof ledger.recordLlmInvocation === 'function') {
    try {
      ledger.recordLlmInvocation({
        component: 'ecosystem_onboarding',
        modelTier: modelRouting.tier,
        modelName: modelRouting.model,
        promptTokens: cfg?.usage?.promptTokens ?? estimateTokensFromText(compactPromptDigest),
        cachedTokens: cfg?.usage?.cachedTokens ?? 0,
        completionTokens: cfg?.usage?.completionTokens ?? estimateTokensFromText(JSON.stringify(cfg)),
        latencyMs,
        succeeded: true,
        outcomeCode: `ONBOARDED:${cfg.id}`
      });
    } catch {
      // non-fatal
    }
  }

  return {
    onboarded: true,
    validated: true,
    config: cfg,
    probedDependencies,
    savedPath,
    modelRouting,
    compactPromptDigest
  };
}
