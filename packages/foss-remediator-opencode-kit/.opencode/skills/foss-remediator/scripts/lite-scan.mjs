#!/usr/bin/env node
/**
 * Lightweight Repository Scanner (Single-Repo, Zero-Dependency, Stateless)
 *
 * Capabilities:
 *  1. Detects ecosystem across 9 standard stacks (Maven, Gradle, Node, Python, Go, .NET, Rust, Ruby, PHP).
 *  2. Extracts direct manifest dependencies + basic 1-2 level local Maven <parent>/<modules> &
 *     managed version hints (flagging external/corporate parents for `./mvnw help:effective-pom` + Rank-1 DM).
 *  3. Runs fast fail-closed reachability grep (source + XML/YAML/properties/SPI runtime assets +
 *     dynamic-loader/auto-config warnings) and extracts bounded ±12-line call-site snippets + 1 test exemplar.
 *
 * Usage:
 *   node lite-scan.mjs --repo <dir> [--package <pkg>] [--symbols <s1,s2>] [--out <jsonPath>]
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  isConcreteVersion,
  isSecretPath,
  isTestPath,
  parseCliArgs,
  safeWalkFiles,
  toPosixRel
} from './lite-utils.mjs';

const CODE_EXT_RE = /\.(?:java|kt|scala|groovy|js|mjs|cjs|jsx|ts|tsx|py|go|cs|rs|rb|php)$/i;
const CONFIG_EXT_RE = /\.(?:xml|ya?ml|properties|toml|conf|cfg|html|ftl|jinja2?|j2)$/i;
const DYNAMIC_SINK_RE =
  /\b(?:Class\.forName|ObjectInputStream|XMLDecoder|Method\.invoke|importlib\.import_module|__import__|eval\s*\(|require\s*\(\s*[^'"]|@SpringBootApplication|EnableAutoConfiguration)\b/;

export function detectEcosystem(repoDir) {
  const abs = path.resolve(repoDir);
  const exists = (f) => fs.existsSync(path.join(abs, f));
  if (exists('pom.xml')) return { ecosystem: 'java-maven', manifest: 'pom.xml' };
  if (exists('build.gradle') || exists('build.gradle.kts')) {
    return { ecosystem: 'java-gradle', manifest: exists('build.gradle.kts') ? 'build.gradle.kts' : 'build.gradle' };
  }
  if (exists('package.json')) return { ecosystem: 'node-npm', manifest: 'package.json' };
  if (exists('pyproject.toml') || exists('requirements.txt')) {
    return { ecosystem: 'python-pip', manifest: exists('pyproject.toml') ? 'pyproject.toml' : 'requirements.txt' };
  }
  if (exists('go.mod')) return { ecosystem: 'go-mod', manifest: 'go.mod' };
  if (exists('Cargo.toml')) return { ecosystem: 'rust-cargo', manifest: 'Cargo.toml' };
  if (exists('Gemfile')) return { ecosystem: 'ruby-bundler', manifest: 'Gemfile' };
  if (exists('composer.json')) return { ecosystem: 'php-composer', manifest: 'composer.json' };
  const csproj = fs.readdirSync(abs).find((f) => f.endsWith('.csproj'));
  if (csproj) return { ecosystem: 'dotnet-nuget', manifest: csproj };
  return { ecosystem: 'unknown', manifest: null };
}

function stripXmlComments(xml) {
  return String(xml || '').replace(/<!--[\s\S]*?-->/g, '');
}

function extractXmlTag(block, tag) {
  const m = String(block || '').match(new RegExp(`<${tag}>\\s*([^<]+?)\\s*</${tag}>`, 'i'));
  return m ? m[1].trim() : null;
}

function parsePomBasic(pomPath) {
  const raw = stripXmlComments(fs.readFileSync(pomPath, 'utf8'));
  const parentMatch = raw.match(/<parent>([\s\S]*?)<\/parent>/i);
  const parent = parentMatch
    ? {
        groupId: extractXmlTag(parentMatch[1], 'groupId'),
        artifactId: extractXmlTag(parentMatch[1], 'artifactId'),
        version: extractXmlTag(parentMatch[1], 'version'),
        relativePath: extractXmlTag(parentMatch[1], 'relativePath')
      }
    : null;

  const props = {};
  const propsMatch = raw.match(/<properties>([\s\S]*?)<\/properties>/i);
  if (propsMatch) {
    for (const m of propsMatch[1].matchAll(/<([a-zA-Z0-9_.-]+)>\s*([^<]*?)\s*<\/\1>/g)) {
      props[m[1]] = m[2].trim();
    }
  }

  const modules = [];
  const modsMatch = raw.match(/<modules>([\s\S]*?)<\/modules>/i);
  if (modsMatch) {
    for (const m of modsMatch[1].matchAll(/<module>\s*([^<]+?)\s*<\/module>/gi)) {
      modules.push(m[1].trim());
    }
  }

  const managed = {};
  const importedBoms = [];
  const dmMatch = raw.match(/<dependencyManagement>([\s\S]*?)<\/dependencyManagement>/i);
  if (dmMatch) {
    for (const m of dmMatch[1].matchAll(/<dependency>([\s\S]*?)<\/dependency>/gi)) {
      const g = extractXmlTag(m[1], 'groupId');
      const a = extractXmlTag(m[1], 'artifactId');
      const v = extractXmlTag(m[1], 'version');
      const scope = extractXmlTag(m[1], 'scope');
      if (g && a && v) {
        if (scope === 'import') importedBoms.push({ packageKey: `${g}:${a}`, version: v });
        else managed[`${g}:${a}`.toLowerCase()] = v;
      }
    }
  }

  const withoutDm = dmMatch ? raw.replace(dmMatch[0], '') : raw;
  const deps = [];
  for (const m of withoutDm.matchAll(/<dependency>([\s\S]*?)<\/dependency>/gi)) {
    const g = extractXmlTag(m[1], 'groupId');
    const a = extractXmlTag(m[1], 'artifactId');
    const v = extractXmlTag(m[1], 'version') || 'managed';
    const scope = extractXmlTag(m[1], 'scope') || 'compile';
    if (g && a) deps.push({ packageKey: `${g}:${a}`, version: v, scope });
  }

  return { parent, props, modules, managed, importedBoms, deps };
}

function interpolateProps(val, props) {
  if (!val || typeof val !== 'string') return val;
  let out = val;
  for (let pass = 0; pass < 3 && out.includes('${'); pass++) {
    out = out.replace(/\$\{([^}]+)\}/g, (full, key) => (props[key] !== undefined ? props[key] : full));
  }
  return out;
}

export function inventoryRepoLite(repoDir) {
  const abs = path.resolve(repoDir);
  const det = detectEcosystem(abs);
  const components = [];
  const parentInfo = {
    hasParent: false,
    hasExternalParent: false,
    needsEffectivePom: false,
    parentChainLocal: [],
    importedBoms: [],
    modules: [],
    advisoryNote: null
  };

  if (det.ecosystem === 'java-maven') {
    const rootPom = path.join(abs, 'pom.xml');
    const parsed = parsePomBasic(rootPom);
    const mergedProps = { ...parsed.props };
    const mergedManaged = { ...parsed.managed };
    parentInfo.modules = [...parsed.modules];
    parentInfo.importedBoms.push(...parsed.importedBoms);

    // Local 1-2 level <relativePath> resolution (external corporate chains flagged for help:effective-pom)
    let curDir = abs;
    let curParent = parsed.parent;
    for (let depth = 0; depth < 2 && curParent; depth++) {
      parentInfo.hasParent = true;
      const relPath = curParent.relativePath === '' ? null : curParent.relativePath || '../pom.xml';
      const candidate = relPath ? path.resolve(curDir, relPath) : null;
      const localPom = candidate && fs.existsSync(candidate) && fs.statSync(candidate).isFile() ? candidate : null;
      if (localPom) {
        const up = parsePomBasic(localPom);
        for (const [k, v] of Object.entries(up.props)) {
          if (!(k in mergedProps)) mergedProps[k] = v;
        }
        for (const [k, v] of Object.entries(up.managed)) {
          if (!(k in mergedManaged)) mergedManaged[k] = v;
        }
        parentInfo.importedBoms.push(...up.importedBoms);
        parentInfo.parentChainLocal.push({
          depth: depth + 1,
          coord: `${curParent.groupId}:${curParent.artifactId}:${curParent.version}`,
          source: 'LOCAL_RELATIVE_PATH'
        });
        curDir = path.dirname(localPom);
        curParent = up.parent;
      } else {
        parentInfo.hasExternalParent = true;
        parentInfo.needsEffectivePom = true;
        parentInfo.parentChainLocal.push({
          depth: depth + 1,
          coord: `${curParent.groupId}:${curParent.artifactId}:${curParent.version}`,
          source: 'EXTERNAL_UNRESOLVED_IN_LITE_MODE'
        });
        parentInfo.advisoryNote =
          'External or multi-level parent POM detected. Run `./mvnw help:effective-pom -Doutput=.foss-remediator/effective-pom.xml` to backfill managed versions; fail closed to Rank-1 child <dependencyManagement> on opaque/corporate/imported-BOM parents and NEVER detach corporate/grandparent POMs.';
        break;
      }
    }

    const collectPomDeps = (pomFile, modLabel) => {
      const p = parsePomBasic(pomFile);
      const localProps = { ...mergedProps, ...p.props };
      const localManaged = { ...mergedManaged, ...p.managed };
      for (const d of p.deps) {
        let ver = interpolateProps(d.version, localProps);
        if (ver === 'managed') {
          const m = localManaged[d.packageKey.toLowerCase()];
          if (m) ver = interpolateProps(m, localProps);
        }
        components.push({
          packageKey: d.packageKey,
          installedVersion: ver,
          managedUnresolved: !isConcreteVersion(ver),
          scope: d.scope,
          manifest: modLabel
        });
      }
      for (const sub of p.modules) {
        const subPom = path.join(path.dirname(pomFile), sub, 'pom.xml');
        if (fs.existsSync(subPom)) {
          collectPomDeps(subPom, toPosixRel(abs, subPom));
        }
      }
    };
    collectPomDeps(rootPom, 'pom.xml');
  } else if (det.ecosystem === 'node-npm') {
    const pkg = JSON.parse(fs.readFileSync(path.join(abs, 'package.json'), 'utf8'));
    for (const section of ['dependencies', 'devDependencies', 'optionalDependencies']) {
      for (const [name, ver] of Object.entries(pkg[section] || {})) {
        components.push({
          packageKey: name,
          installedVersion: String(ver).replace(/^[~^]/, ''),
          scope: section,
          manifest: 'package.json'
        });
      }
    }
  } else if (det.ecosystem === 'python-pip') {
    const reqPath = path.join(abs, 'requirements.txt');
    if (fs.existsSync(reqPath)) {
      for (const line of fs.readFileSync(reqPath, 'utf8').split(/\r?\n/)) {
        const clean = line.replace(/#.*$/, '').trim();
        const m = clean.match(/^([A-Za-z0-9_.-]+)\s*(?:==|>=|~=)\s*([^\s;,]+)/);
        if (m) components.push({ packageKey: m[1], installedVersion: m[2], scope: 'runtime', manifest: 'requirements.txt' });
      }
    }
  } else if (det.ecosystem === 'go-mod') {
    const raw = fs.readFileSync(path.join(abs, 'go.mod'), 'utf8');
    for (const m of raw.matchAll(/^\s*([a-zA-Z0-9._/-]+\.[a-zA-Z0-9._/-]+)\s+(v[0-9][^\s]*)/gm)) {
      components.push({ packageKey: m[1], installedVersion: m[2], scope: 'runtime', manifest: 'go.mod' });
    }
  } else if (det.ecosystem === 'rust-cargo') {
    const raw = fs.readFileSync(path.join(abs, 'Cargo.toml'), 'utf8');
    for (const m of raw.matchAll(/^\s*([a-zA-Z0-9_-]+)\s*=\s*(?:"([^"]+)"|\{[^}]*version\s*=\s*"([^"]+)")/gm)) {
      const ver = m[2] || m[3];
      if (ver) components.push({ packageKey: m[1], installedVersion: ver, scope: 'runtime', manifest: 'Cargo.toml' });
    }
  } else if (det.ecosystem === 'dotnet-nuget' && det.manifest) {
    const raw = fs.readFileSync(path.join(abs, det.manifest), 'utf8');
    for (const m of raw.matchAll(/<PackageReference\s+[^>]*Include="([^"]+)"[^>]*Version="([^"]+)"/gi)) {
      components.push({ packageKey: m[1], installedVersion: m[2], scope: 'runtime', manifest: det.manifest });
    }
  }

  return { ...det, parentInfo, componentCount: components.length, components };
}

function stripSimpleComments(line) {
  return String(line || '').replace(/\/\/.*$/, '').replace(/(^|\s)#.*$/, '$1');
}

export function scanCallSitesLite(repoDir, { packageKey = null, symbols = [], contextLines = 12, maxSnippets = 15 } = {}) {
  const abs = path.resolve(repoDir);
  const files = safeWalkFiles(abs);
  const terms = new Set();
  if (packageKey) {
    const parts = String(packageKey).split(/[:/]/).filter(Boolean);
    for (const p of parts) {
      if (p.length >= 3) terms.add(p.toLowerCase());
    }
    const last = parts[parts.length - 1];
    if (last && last.includes('-')) {
      for (const seg of last.split('-')) {
        if (seg.length >= 4 && !/^(?:core|java|util|impl|api|spring|boot|starter)$/.test(seg.toLowerCase())) {
          terms.add(seg.toLowerCase());
        }
      }
    }
  }
  for (const s of symbols || []) {
    if (s && String(s).trim().length >= 2) terms.add(String(s).trim().toLowerCase());
  }

  const codeMatches = [];
  const runtimeConfigMatches = [];
  const dynamicWarnings = [];
  let testExemplar = null;
  let existingTestFiles = 0;

  for (const f of files) {
    if (isSecretPath(f.rel)) continue;
    if (isTestPath(f.rel)) {
      existingTestFiles += 1;
      if (!testExemplar && CODE_EXT_RE.test(f.rel)) testExemplar = f.rel;
      continue;
    }
    const isCode = CODE_EXT_RE.test(f.rel);
    const isCfg = CONFIG_EXT_RE.test(f.rel) || f.rel.includes('META-INF/services/');
    if (!isCode && !isCfg) continue;

    let raw;
    try {
      raw = fs.readFileSync(f.abs, 'utf8');
    } catch {
      continue;
    }
    if (raw.length > 512 * 1024) continue;
    const lines = raw.split(/\r?\n/);

    for (let i = 0; i < lines.length; i++) {
      const stripped = stripSimpleComments(lines[i]);
      const lower = stripped.toLowerCase();
      if (isCode && DYNAMIC_SINK_RE.test(stripped) && dynamicWarnings.length < 10) {
        dynamicWarnings.push({ file: f.rel, line: i + 1, excerpt: stripped.trim().slice(0, 140) });
      }
      if (terms.size === 0) continue;
      const hitTerm = [...terms].find((t) => lower.includes(t));
      if (!hitTerm) continue;

      if (isCfg) {
        runtimeConfigMatches.push({ file: f.rel, line: i + 1, matchedTerm: hitTerm, excerpt: lines[i].trim().slice(0, 140) });
      } else if (codeMatches.length < maxSnippets) {
        const start = Math.max(0, i - contextLines);
        const end = Math.min(lines.length - 1, i + contextLines);
        const snippet = [];
        for (let ln = start; ln <= end; ln++) {
          const marker = ln === i ? '>>>' : '   ';
          snippet.push(`${marker} ${String(ln + 1).padStart(4, ' ')} | ${lines[ln]}`);
        }
        codeMatches.push({
          file: f.rel,
          line: i + 1,
          matchedTerm: hitTerm,
          snippet: snippet.join('\n')
        });
      }
    }
  }

  // Fail-closed reachability verdict (Layers 1-3 heuristics; never claims UNREACHABLE when uncertain!)
  let reachabilityVerdict = 'POTENTIALLY_REACHABLE';
  let reachabilityReason = 'Fail-closed default in lite scan (no bytecode/runtime trace).';
  if (codeMatches.length > 0) {
    reachabilityVerdict = 'REACHABLE_DIRECT';
    reachabilityReason = `Found ${codeMatches.length} source call-site/import match(es).`;
  } else if (runtimeConfigMatches.length > 0) {
    reachabilityVerdict = 'POTENTIALLY_REACHABLE_RUNTIME_CONFIG';
    reachabilityReason = `Found ${runtimeConfigMatches.length} non-code XML/YAML/SPI config reference(s) (Layer 1).`;
  } else if (dynamicWarnings.length > 0) {
    reachabilityVerdict = 'POTENTIALLY_REACHABLE_DYNAMIC_GUARD';
    reachabilityReason = `Detected ${dynamicWarnings.length} reflection/dynamic-loader/auto-config hint(s) (Layer 3 fail-closed).`;
  } else if (terms.size > 0) {
    reachabilityVerdict = 'NO_DIRECT_REF_VERIFY_TRANSITIVE';
    reachabilityReason =
      'Zero direct source/config hits found; MUST verify 0 transitive dependents via native dependency tree before Track A/B (fail closed if unresolved).';
  }

  return {
    searchTerms: [...terms],
    reachabilityVerdict,
    reachabilityReason,
    existingTestFiles,
    zeroTestRepoWarning: existingTestFiles === 0 ? 'STOP-003: Zero test files found; author runnable baseline tests first (testsExecuted >= 1).' : null,
    testExemplar,
    codeMatches,
    runtimeConfigMatches,
    dynamicWarnings
  };
}

export function runLiteScan({ repoDir = '.', packageKey = null, symbols = [], contextLines = 12 } = {}) {
  const inventory = inventoryRepoLite(repoDir);
  const reachability = scanCallSitesLite(repoDir, { packageKey, symbols, contextLines });
  return {
    mode: 'LITE_SCAN',
    repoDir: path.resolve(repoDir),
    inventory,
    reachability
  };
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))) {
  const { flags } = parseCliArgs(process.argv.slice(2));
  const repoDir = flags.repo || '.';
  const symbols = flags.symbols ? String(flags.symbols).split(',').map((s) => s.trim()).filter(Boolean) : [];
  const contextLines = flags.context ? Math.max(4, Math.min(30, Number(flags.context) || 12)) : 12;
  const result = runLiteScan({ repoDir, packageKey: flags.package || null, symbols, contextLines });
  const json = JSON.stringify(result, null, 2);
  if (flags.out) {
    fs.mkdirSync(path.dirname(path.resolve(flags.out)), { recursive: true });
    fs.writeFileSync(path.resolve(flags.out), json + '\n', 'utf8');
  }
  process.stdout.write(json + '\n');
}
