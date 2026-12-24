#!/usr/bin/env node
/**
 * Lightweight Repository Scanner (Single-Repo, 1-Pass Multi-CVE, Zero-Dependency)
 *
 * Capabilities:
 *  1. Detects & parses all 9 ecosystems (Maven, Gradle, Node/npm, Python/pip+pyproject,
 *     Go, .NET, Rust, Ruby, PHP) including lockfile transitives (`package-lock.json`,
 *     `pnpm-lock.yaml`, `yarn.lock`, `go.sum`, `Cargo.lock`, `Gemfile.lock`, `composer.lock`).
 *  2. Resolves N-level Maven `<parent>` chains (up to 12 levels, cycle-safe) via `<relativePath>`
 *     + read-only local `~/.m2/repository` POM lookup + recursive `<modules>` + `${revision}` +
 *     closest-first `<properties>` vs `PARENT_LITERAL_DM` vs `IMPORTED_BOM` + Spring Boot 2.x / JDK < 17 guard.
 *  3. Supports **1-pass multi-CVE batch scanning** (`--triage-json` or `--packages`) with repo-local
 *     `(mtimeMs, size)` cache (`.foss-remediator/scan-cache.json`).
 *  4. Extracts repo-specific call-site anatomy (`enclosingMethod`, `returnBinding`, `downstreamReturnUsage`,
 *     `caughtExceptions`, `reachingEndpoints`, 1-hop `directCallers`, structural `blastScore` / `blastRiskTier`,
 *     bounded `±12`-line snippets, `testExemplar`, and curated public OSS Track D major-upgrade failure-mode hints).
 *
 * Usage:
 *   node lite-scan.mjs --repo <dir> [--package <pkg>] [--packages <p1,p2>] [--triage-json <triage.json>]
 *                      [--symbols <s1,s2>] [--out <jsonPath>]
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  isConcreteVersion,
  isSecretPath,
  isTestPath,
  parseCliArgs,
  parseVersionTuple,
  safeWalkFiles,
  toPosixRel
} from './lite-utils.mjs';

const CODE_EXT_RE = /\.(?:java|kt|scala|groovy|js|mjs|cjs|jsx|ts|tsx|py|go|cs|rs|rb|php)$/i;
const CONFIG_EXT_RE = /\.(?:xml|ya?ml|properties|toml|conf|cfg|html|ftl|jinja2?|j2)$/i;
const DYNAMIC_SINK_RE =
  /\b(?:Class\.forName|ObjectInputStream|XMLDecoder|Method\.invoke|importlib\.import_module|__import__|eval\s*\(|require\s*\(\s*[^'"]|@SpringBootApplication|EnableAutoConfiguration)\b/;
const ENDPOINT_RE =
  /@(?:Get|Post|Put|Delete|Patch|Request)Mapping\s*\(\s*(?:value\s*=\s*)?['"]([^'"]+)['"]|@(?:app|router|bp)\.(?:get|post|put|delete|patch|route)\s*\(\s*['"]([^'"]+)['"]|\b(?:app|router)\.(?:get|post|put|delete|patch|use)\s*\(\s*['"]([^'"]+)['"]|\[Http(?:Get|Post|Put|Delete|Patch)\s*\(\s*"([^"]+)"\s*\)\]|http\.HandleFunc\s*\(\s*"([^"]+)"/i;

// Curated public OSS major-upgrade failure-mode hints to guide @foss-test-architect & @foss-remediator
const PUBLIC_MAJOR_FAILURE_HINTS = [
  {
    re: /snakeyaml/i,
    notes: [
      'SnakeYAML 2.x removed no-arg `new Constructor()` / `new SafeConstructor()` -> requires `new SafeConstructor(new LoaderOptions())`',
      'Arbitrary Java global tags (`!!java...`) are rejected by default in 2.x; verify safe tag loading & numeric/map type contracts'
    ]
  },
  {
    re: /jackson-databind|jackson-core/i,
    notes: [
      'Jackson major upgrades can change `DeserializationFeature` defaults, polymorphic typing (`DefaultTyping`), or numeric coercion',
      'Pin exact JSON field names, BigDecimal precision, null handling, and unknown-property failure behavior'
    ]
  },
  {
    re: /spring-boot|spring-web|spring-security|tomcat/i,
    notes: [
      'Spring Boot 3.x / Tomcat 10+ migrate `javax.*` -> `jakarta.*` and require JDK 17+ (incompatible with Boot 2.x / JDK 8-11)',
      'Trailing-slash route matching and `SecurityFilterChain` bean configuration changed in Spring 6 / Security 6'
    ]
  },
  {
    re: /logback/i,
    notes: [
      'Logback 1.4+ requires SLF4J 2.x and Jakarta EE (breaks Spring Boot 2.x / JDK 8-11 if pinned directly)'
    ]
  },
  {
    re: /commons-text/i,
    notes: [
      'Commons Text 1.10+ disables `script`, `dns`, and `url` StringLookup interpolators by default; verify legitimate `${...}` placeholders still expand'
    ]
  },
  {
    re: /^axios$/i,
    notes: [
      'Axios 1.x changed `AxiosHeaders` class behavior, error response shape, and URL serialization for arrays/params'
    ]
  },
  {
    re: /^express$/i,
    notes: [
      'Express 5 drops deprecated `res.send(status, body)`, changes path wildcards, and rejects unhandled async errors automatically'
    ]
  },
  {
    re: /^pydantic$/i,
    notes: [
      'Pydantic v2 renames `.dict()` -> `.model_dump()`, `.parse_obj()` -> `.model_validate()`, and `@validator` -> `@field_validator`'
    ]
  },
  {
    re: /^werkzeug$|^flask$/i,
    notes: [
      'Werkzeug 3.x removes `url_quote`/`url_encode` (`urllib.parse.quote`) and `safe_str_cmp` (`hmac.compare_digest`)'
    ]
  },
  {
    re: /^urllib3$/i,
    notes: [
      'urllib3 2.x requires OpenSSL 1.1.1+ and removes deprecated `method_whitelist` (use `allowed_methods`) and `ssl_version` kwargs'
    ]
  }
];

function getMajorFailureHints(packageKey) {
  const pk = String(packageKey || '');
  const out = [];
  for (const h of PUBLIC_MAJOR_FAILURE_HINTS) {
    if (h.re.test(pk)) out.push(...h.notes);
  }
  return out;
}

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
  const managedRaw = {};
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
        else {
          managed[`${g}:${a}`.toLowerCase()] = v;
          managedRaw[`${g}:${a}`.toLowerCase()] = { rawVersion: v, isPropertyRef: /^\$\{[^}]+\}$/.test(v) };
        }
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

  return { parent, props, modules, managed, managedRaw, importedBoms, deps };
}

function interpolateProps(val, props) {
  if (!val || typeof val !== 'string') return val;
  let out = val;
  for (let pass = 0; pass < 4 && out.includes('${'); pass++) {
    out = out.replace(/\$\{([^}]+)\}/g, (full, key) => (props[key] !== undefined ? props[key] : full));
  }
  return out;
}

function resolveLocalM2Pom(groupId, artifactId, version, m2RepoDir) {
  if (!groupId || !artifactId || !isConcreteVersion(version)) return null;
  const repoRoot = m2RepoDir || path.join(os.homedir(), '.m2', 'repository');
  const candidate = path.join(repoRoot, ...groupId.split('.'), artifactId, version, `${artifactId}-${version}.pom`);
  return fs.existsSync(candidate) && fs.statSync(candidate).isFile() ? candidate : null;
}

export function inventoryRepoLite(repoDir, { m2RepoDir = null } = {}) {
  const abs = path.resolve(repoDir);
  const det = detectEcosystem(abs);
  const components = [];
  const parentInfo = {
    hasParent: false,
    hasExternalParent: false,
    needsEffectivePom: false,
    parentChainLocal: [],
    importedBoms: [],
    managedOriginMap: {},
    modules: [],
    inheritedJavaVersion: null,
    inheritedSpringBootVersion: null,
    legacyBoot2Guard: false,
    advisoryNote: null
  };

  if (det.ecosystem === 'java-maven') {
    const rootPom = path.join(abs, 'pom.xml');
    const parsed = parsePomBasic(rootPom);
    const mergedProps = { ...parsed.props };
    const mergedManaged = { ...parsed.managed };
    const managedOriginMap = {};
    for (const [k, meta] of Object.entries(parsed.managedRaw)) {
      managedOriginMap[k] = {
        layer: 0,
        originKind: meta.isPropertyRef ? 'LOCAL_PROPERTY' : 'LOCAL_LITERAL_DM',
        rawVersion: meta.rawVersion
      };
    }
    parentInfo.modules = [...parsed.modules];
    parentInfo.importedBoms.push(...parsed.importedBoms);

    // N-level Maven parent chain traversal (up to 12 levels, cycle-safe) via <relativePath> + local ~/.m2 cache
    let curDir = abs;
    let curParent = parsed.parent;
    const visitedCoords = new Set();
    for (let depth = 0; depth < 12 && curParent; depth++) {
      parentInfo.hasParent = true;
      const pVer = interpolateProps(curParent.version || '', mergedProps);
      const coordKey = `${curParent.groupId}:${curParent.artifactId}:${pVer}`;
      if (visitedCoords.has(coordKey)) break;
      visitedCoords.add(coordKey);

      if (/^org\.springframework\.boot:spring-boot-starter-parent$/i.test(`${curParent.groupId}:${curParent.artifactId}`) && isConcreteVersion(pVer)) {
        parentInfo.inheritedSpringBootVersion = pVer;
      }

      const relPath = curParent.relativePath === '' ? null : curParent.relativePath || '../pom.xml';
      const candidateRel = relPath ? path.resolve(curDir, relPath) : null;
      let resolvedPom = candidateRel && fs.existsSync(candidateRel) && fs.statSync(candidateRel).isFile() ? candidateRel : null;
      let sourceKind = 'LOCAL_RELATIVE_PATH';

      if (!resolvedPom) {
        const m2Pom = resolveLocalM2Pom(curParent.groupId, curParent.artifactId, pVer, m2RepoDir);
        if (m2Pom) {
          resolvedPom = m2Pom;
          sourceKind = 'LOCAL_M2_REPOSITORY';
        }
      }

      if (resolvedPom) {
        const up = parsePomBasic(resolvedPom);
        for (const [k, v] of Object.entries(up.props)) {
          if (!(k in mergedProps)) mergedProps[k] = v;
        }
        for (const [k, v] of Object.entries(up.managed)) {
          if (!(k in mergedManaged)) {
            mergedManaged[k] = v;
            const meta = up.managedRaw[k];
            managedOriginMap[k] = {
              layer: depth + 1,
              originKind: meta?.isPropertyRef ? 'INHERITED_PROPERTY' : 'PARENT_LITERAL_DM',
              rawVersion: v,
              ancestorCoord: coordKey
            };
          }
        }
        for (const bom of up.importedBoms) {
          parentInfo.importedBoms.push({ ...bom, version: interpolateProps(bom.version, mergedProps), depth: depth + 1 });
        }
        parentInfo.parentChainLocal.push({ depth: depth + 1, coord: coordKey, source: sourceKind });
        curDir = path.dirname(resolvedPom);
        curParent = up.parent;
      } else {
        parentInfo.hasExternalParent = true;
        parentInfo.needsEffectivePom = true;
        parentInfo.parentChainLocal.push({ depth: depth + 1, coord: coordKey, source: 'EXTERNAL_UNRESOLVED' });
        parentInfo.advisoryNote =
          'Unresolved external parent POM in chain. Run `./mvnw help:effective-pom -Doutput=.foss-remediator/effective-pom.xml` to backfill managed versions; fail closed to Rank-1 child <dependencyManagement> on opaque/corporate/imported-BOM parents and NEVER detach corporate/grandparent POMs.';
        break;
      }
    }

    const javaVerRaw = mergedProps['java.version'] || mergedProps['maven.compiler.release'] || mergedProps['maven.compiler.source'] || null;
    if (javaVerRaw) parentInfo.inheritedJavaVersion = interpolateProps(javaVerRaw, mergedProps);
    const bootTuple = parseVersionTuple(parentInfo.inheritedSpringBootVersion);
    const javaNum = Number(String(parentInfo.inheritedJavaVersion || '').replace(/^1\./, ''));
    parentInfo.legacyBoot2Guard = Boolean((bootTuple && bootTuple.major < 3) || (javaNum > 0 && javaNum < 17));
    parentInfo.managedOriginMap = managedOriginMap;

    const visitedPoms = new Set();
    const collectPomDeps = (pomFile, modLabel) => {
      const absPom = path.resolve(pomFile);
      if (visitedPoms.has(absPom)) return;
      visitedPoms.add(absPom);
      const p = parsePomBasic(absPom);
      const localProps = { ...mergedProps, ...p.props };
      const localManaged = { ...mergedManaged, ...p.managed };
      for (const d of p.deps) {
        let ver = interpolateProps(d.version, localProps);
        if (ver === 'managed') {
          const m = localManaged[d.packageKey.toLowerCase()];
          if (m) ver = interpolateProps(m, localProps);
        }
        const origin = managedOriginMap[d.packageKey.toLowerCase()] || null;
        components.push({
          packageKey: d.packageKey,
          installedVersion: ver,
          managedUnresolved: !isConcreteVersion(ver),
          managedOrigin: origin?.originKind || null,
          scope: d.scope,
          manifest: modLabel
        });
      }
      for (const sub of p.modules) {
        const subPom = path.join(path.dirname(absPom), sub, 'pom.xml');
        if (fs.existsSync(subPom)) {
          if (!parentInfo.modules.includes(sub)) parentInfo.modules.push(sub);
          collectPomDeps(subPom, toPosixRel(abs, subPom));
        }
      }
    };
    collectPomDeps(rootPom, 'pom.xml');
  } else if (det.ecosystem === 'java-gradle' && det.manifest) {
    const raw = fs.readFileSync(path.join(abs, det.manifest), 'utf8');
    for (const m of raw.matchAll(/(?:implementation|api|compileOnly|runtimeOnly|testImplementation)\s*\(?\s*['"]([^:'"]+):([^:'"]+):([^'"\s]+)['"]/g)) {
      components.push({ packageKey: `${m[1]}:${m[2]}`, installedVersion: m[3], scope: 'runtime', manifest: det.manifest });
    }
  } else if (det.ecosystem === 'node-npm') {
    const seen = new Set();
    const pkg = JSON.parse(fs.readFileSync(path.join(abs, 'package.json'), 'utf8'));
    for (const section of ['dependencies', 'devDependencies', 'optionalDependencies']) {
      for (const [name, ver] of Object.entries(pkg[section] || {})) {
        seen.add(name);
        components.push({
          packageKey: name,
          installedVersion: String(ver).replace(/^[~^]/, ''),
          scope: section,
          manifest: 'package.json'
        });
      }
    }
    const lockPath = path.join(abs, 'package-lock.json');
    if (fs.existsSync(lockPath)) {
      try {
        const lock = JSON.parse(fs.readFileSync(lockPath, 'utf8'));
        for (const [pkPath, meta] of Object.entries(lock.packages || {})) {
          if (!pkPath || !meta?.version) continue;
          const nmIdx = pkPath.lastIndexOf('node_modules/');
          if (nmIdx < 0) continue;
          const name = pkPath.slice(nmIdx + 'node_modules/'.length);
          if (!seen.has(name)) {
            seen.add(name);
            components.push({ packageKey: name, installedVersion: String(meta.version), scope: 'transitive', manifest: 'package-lock.json' });
          }
        }
      } catch {
        // ignore invalid lockfile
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
    const pyprojPath = path.join(abs, 'pyproject.toml');
    if (fs.existsSync(pyprojPath)) {
      const raw = fs.readFileSync(pyprojPath, 'utf8');
      for (const m of raw.matchAll(/["']([A-Za-z0-9_.-]+)\s*(?:==|>=|~=)\s*([^"';,\s]+)["']/g)) {
        if (!components.some((c) => c.packageKey.toLowerCase() === m[1].toLowerCase())) {
          components.push({ packageKey: m[1], installedVersion: m[2], scope: 'runtime', manifest: 'pyproject.toml' });
        }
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
  } else if (det.ecosystem === 'ruby-bundler') {
    const raw = fs.readFileSync(path.join(abs, 'Gemfile'), 'utf8');
    for (const m of raw.matchAll(/^\s*gem\s+['"]([^'"]+)['"](?:\s*,\s*['"]([^'"]+)['"])?/gm)) {
      components.push({ packageKey: m[1], installedVersion: (m[2] || 'unknown').replace(/^[~>=<\s]+/, ''), scope: 'runtime', manifest: 'Gemfile' });
    }
  } else if (det.ecosystem === 'php-composer') {
    try {
      const comp = JSON.parse(fs.readFileSync(path.join(abs, 'composer.json'), 'utf8'));
      for (const sec of ['require', 'require-dev']) {
        for (const [name, ver] of Object.entries(comp[sec] || {})) {
          if (name === 'php' || name.startsWith('ext-')) continue;
          components.push({ packageKey: name, installedVersion: String(ver).replace(/^[~^>=<\s]+/, ''), scope: sec, manifest: 'composer.json' });
        }
      }
    } catch {
      // ignore invalid composer.json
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

function findEnclosingMethod(lines, lineIdx) {
  for (let i = lineIdx; i >= Math.max(0, lineIdx - 40); i--) {
    const l = lines[i];
    const m =
      l.match(/(?:public|private|protected|static|async|def|func|fn)\s+(?:[A-Za-z0-9_<>,\[\]?.\s]+\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*\(/) ||
      l.match(/^\s*(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(/);
    if (m && !/^(?:if|for|while|switch|catch|return|new)$/.test(m[1])) {
      return { name: m[1], line: i + 1 };
    }
  }
  return null;
}

function extractReturnAndExceptions(lines, lineIdx) {
  const line = String(lines[lineIdx] || '');
  let returnBinding = null;
  if (/^\s*return\b/.test(line)) {
    returnBinding = 'returned_directly';
  } else {
    const assignM = line.match(/(?:const|let|var|final\s+[A-Za-z0-9_<>,\s?]+|[A-Za-z0-9_<>,\s?]+)\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*=/);
    if (assignM) returnBinding = assignM[1];
  }
  const downstreamReturnUsage = [];
  if (returnBinding && returnBinding !== 'returned_directly') {
    const varRe = new RegExp(`\\b${returnBinding.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`);
    for (let j = lineIdx + 1; j < Math.min(lines.length, lineIdx + 15) && downstreamReturnUsage.length < 5; j++) {
      if (varRe.test(lines[j])) downstreamReturnUsage.push(`L${j + 1}: ${lines[j].trim().slice(0, 120)}`);
    }
  }
  const caughtExceptions = [];
  for (let j = lineIdx + 1; j < Math.min(lines.length, lineIdx + 20); j++) {
    const cm = lines[j].match(/\b(?:catch|except)\s*\(?\s*([A-Za-z0-9_.,|\s]+)/);
    if (cm && caughtExceptions.length < 4) caughtExceptions.push(cm[1].trim().slice(0, 80));
  }
  return { returnBinding, downstreamReturnUsage, caughtExceptions };
}

function extractImportedSymbolsForFile(lines, terms) {
  const syms = new Set();
  const stopWords = new Set(['import', 'from', 'require', 'const', 'let', 'var', 'default', 'static', 'class', 'public', 'async', 'await', 'type']);
  const addSym = (raw) => {
    const s = String(raw || '').trim();
    if (s.length >= 3 && /^[A-Za-z_][A-Za-z0-9_]*$/.test(s) && !stopWords.has(s.toLowerCase())) {
      syms.add(s);
    }
  };

  for (const rawLine of lines) {
    const line = stripSimpleComments(rawLine).trim();
    if (!/^(?:import|from|const|let|var|using)\b/.test(line) && !line.includes('require(')) continue;
    const lower = line.toLowerCase();
    if (!terms.some((t) => lower.includes(t))) continue;

    // Java / Kotlin / Scala: `import org.yaml.snakeyaml.Yaml;`
    const javaM = line.match(/^import\s+(?:static\s+)?[A-Za-z0-9_.]+\.([A-Z][A-Za-z0-9_]*)\s*;?$/);
    if (javaM) addSym(javaM[1]);

    // Python: `from pkg import Foo, Bar as Baz` or `import pkg as p`
    const pyFromM = line.match(/^from\s+\S+\s+import\s+(.+)$/);
    if (pyFromM) {
      for (const part of pyFromM[1].replace(/[()]/g, '').split(',')) {
        const asM = part.trim().match(/^([A-Za-z_]\w*)(?:\s+as\s+([A-Za-z_]\w*))?$/);
        if (asM) {
          addSym(asM[2] || asM[1]);
          addSym(asM[1]);
        }
      }
    }
    const pyImpM = line.match(/^import\s+([A-Za-z0-9_.]+)(?:\s+as\s+([A-Za-z_]\w*))?$/);
    if (pyImpM && pyImpM[2]) addSym(pyImpM[2]);

    // JS/TS ESM & CommonJS
    const esmDef = line.match(/^import\s+([A-Za-z_]\w*)\s+from\s+['"]/);
    if (esmDef) addSym(esmDef[1]);
    const esmNamed = line.match(/^import\s+\{([^}]+)\}\s+from\s+['"]/);
    if (esmNamed) {
      for (const part of esmNamed[1].split(',')) {
        const asM = part.trim().match(/^([A-Za-z_]\w*)(?:\s+as\s+([A-Za-z_]\w*))?$/);
        if (asM) addSym(asM[2] || asM[1]);
      }
    }
    const cjsM = line.match(/^(?:const|let|var)\s+(?:\{([^}]+)\}|([A-Za-z_]\w*))\s*=\s*require\s*\(/);
    if (cjsM) {
      if (cjsM[2]) addSym(cjsM[2]);
      if (cjsM[1]) {
        for (const p of cjsM[1].split(',')) addSym(p.split(':').pop());
      }
    }
  }
  return [...syms];
}

function buildSearchTermsForPackage(packageKey, symbols = []) {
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
  return [...terms];
}

/**
 * 1-pass multi-package call-site scanner with repo-local stat cache (`.foss-remediator/scan-cache.json`).
 */
export function scanBatchPackagesLite(repoDir, packages = [], { symbolsByPackage = {}, contextLines = 12, maxSnippets = 15 } = {}) {
  const abs = path.resolve(repoDir);
  const files = safeWalkFiles(abs);
  const cachePath = path.join(abs, '.foss-remediator', 'scan-cache.json');
  let prevCache = {};
  if (fs.existsSync(cachePath)) {
    try {
      prevCache = JSON.parse(fs.readFileSync(cachePath, 'utf8'));
    } catch {
      prevCache = {};
    }
  }
  const nextCache = {};

  const pkgTargets = (packages || []).filter(Boolean).map((pk) => ({
    packageKey: pk,
    terms: buildSearchTermsForPackage(pk, symbolsByPackage[pk] || []),
    codeMatches: [],
    runtimeConfigMatches: [],
    sinkFiles: new Set(),
    reachingEndpoints: new Set()
  }));

  const dynamicWarnings = [];
  const fileContents = new Map();
  let testExemplar = null;
  let existingTestFiles = 0;
  let cacheHits = 0;
  let scannedFiles = 0;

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

    let st;
    try {
      st = fs.statSync(f.abs);
    } catch {
      continue;
    }
    if (st.size > 512 * 1024) continue;

    let raw;
    try {
      raw = fs.readFileSync(f.abs, 'utf8');
    } catch {
      continue;
    }
    const lines = raw.split(/\r?\n/);
    if (isCode) fileContents.set(f.rel, raw);

    const cached = prevCache[f.rel];
    let fileEndpoints = [];
    let fileDynamic = [];
    scannedFiles += 1;
    if (cached && cached.mtimeMs === st.mtimeMs && cached.size === st.size) {
      cacheHits += 1;
      fileEndpoints = cached.endpoints || [];
      fileDynamic = cached.dynamic || [];
    } else {
      for (let i = 0; i < lines.length; i++) {
        const stripped = stripSimpleComments(lines[i]);
        if (isCode && DYNAMIC_SINK_RE.test(stripped) && fileDynamic.length < 4) {
          fileDynamic.push({ file: f.rel, line: i + 1, excerpt: stripped.trim().slice(0, 140) });
        }
        if (isCode) {
          const epM = stripped.match(ENDPOINT_RE);
          const ep = epM ? epM[1] || epM[2] || epM[3] || epM[4] || epM[5] : null;
          if (ep && !fileEndpoints.includes(ep)) fileEndpoints.push(ep);
        }
      }
    }
    nextCache[f.rel] = { mtimeMs: st.mtimeMs, size: st.size, endpoints: fileEndpoints, dynamic: fileDynamic };
    for (const dw of fileDynamic) {
      if (dynamicWarnings.length < 10) dynamicWarnings.push(dw);
    }

    if (pkgTargets.length === 0) continue;

    // Auto-harvest imported symbol aliases per package in this file so call sites like `new Yaml().load(...)`
    // are captured automatically even when only `--triage-json` (without explicit `--symbols`) is passed!
    const fileSymRegexByTarget = isCode
      ? pkgTargets.map((target) => {
          const syms = extractImportedSymbolsForFile(lines, target.terms);
          if (syms.length === 0) return null;
          return new RegExp(`\\b(?:${syms.map((s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|')})\\b`);
        })
      : pkgTargets.map(() => null);

    for (let i = 0; i < lines.length; i++) {
      const stripped = stripSimpleComments(lines[i]);
      const lower = stripped.toLowerCase();
      for (let tIdx = 0; tIdx < pkgTargets.length; tIdx++) {
        const target = pkgTargets[tIdx];
        if (target.terms.length === 0) continue;
        let hitTerm = target.terms.find((t) => lower.includes(t)) || null;
        if (!hitTerm && fileSymRegexByTarget[tIdx]) {
          const sm = stripped.match(fileSymRegexByTarget[tIdx]);
          if (sm) hitTerm = sm[0];
        }
        if (!hitTerm) continue;

        if (isCfg) {
          target.runtimeConfigMatches.push({ file: f.rel, line: i + 1, matchedTerm: hitTerm, excerpt: lines[i].trim().slice(0, 140) });
        } else if (target.codeMatches.length < maxSnippets) {
          target.sinkFiles.add(f.rel);
          for (const ep of fileEndpoints) target.reachingEndpoints.add(`${f.rel}: ${ep}`);
          const start = Math.max(0, i - contextLines);
          const end = Math.min(lines.length - 1, i + contextLines);
          const snippet = [];
          for (let ln = start; ln <= end; ln++) {
            const marker = ln === i ? '>>>' : '   ';
            snippet.push(`${marker} ${String(ln + 1).padStart(4, ' ')} | ${lines[ln]}`);
          }
          const enc = findEnclosingMethod(lines, i);
          const retInfo = extractReturnAndExceptions(lines, i);
          target.codeMatches.push({
            file: f.rel,
            line: i + 1,
            matchedTerm: hitTerm,
            enclosingMethod: enc ? `${enc.name}@L${enc.line}` : null,
            returnBinding: retInfo.returnBinding,
            downstreamReturnUsage: retInfo.downstreamReturnUsage,
            caughtExceptions: retInfo.caughtExceptions,
            snippet: snippet.join('\n')
          });
        }
      }
    }
  }

  try {
    fs.mkdirSync(path.dirname(cachePath), { recursive: true });
    fs.writeFileSync(cachePath, JSON.stringify(nextCache), 'utf8');
  } catch {
    // non-fatal cache write
  }

  // 1-hop direct caller lookup for each package's sink files
  const byPackage = {};
  for (const target of pkgTargets) {
    const directCallers = new Set();
    for (const sinkFile of target.sinkFiles) {
      const stem = path.basename(sinkFile, path.extname(sinkFile));
      if (stem.length < 3) continue;
      const stemRe = new RegExp(`\\b${stem.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`);
      for (const [rel, body] of fileContents.entries()) {
        if (rel === sinkFile || target.sinkFiles.has(rel)) continue;
        if (stemRe.test(body)) directCallers.add(rel);
      }
    }
    const endpoints = [...target.reachingEndpoints];
    const blastScore = 4 * directCallers.size + 2 * endpoints.length + (target.sinkFiles.size > 0 ? 2 : 0);
    const blastRiskTier = blastScore > 24 ? 'CRITICAL' : blastScore > 12 ? 'HIGH' : blastScore > 4 ? 'MEDIUM' : 'LOW';

    let reachabilityVerdict = 'POTENTIALLY_REACHABLE';
    let reachabilityReason = 'Fail-closed default in lite scan (no bytecode/runtime trace).';
    if (target.codeMatches.length > 0) {
      reachabilityVerdict = 'REACHABLE_DIRECT';
      reachabilityReason = `Found ${target.codeMatches.length} source call-site/import match(es) across ${target.sinkFiles.size} file(s).`;
    } else if (target.runtimeConfigMatches.length > 0) {
      reachabilityVerdict = 'POTENTIALLY_REACHABLE_RUNTIME_CONFIG';
      reachabilityReason = `Found ${target.runtimeConfigMatches.length} non-code XML/YAML/SPI config reference(s) (Layer 1).`;
    } else if (dynamicWarnings.length > 0) {
      reachabilityVerdict = 'POTENTIALLY_REACHABLE_DYNAMIC_GUARD';
      reachabilityReason = `Detected ${dynamicWarnings.length} reflection/dynamic-loader/auto-config hint(s) (Layer 3 fail-closed).`;
    } else if (target.terms.length > 0) {
      reachabilityVerdict = 'NO_DIRECT_REF_VERIFY_TRANSITIVE';
      reachabilityReason =
        'Zero direct source/config hits found; MUST verify 0 transitive dependents via native dependency tree before Track A/B (fail closed if unresolved).';
    }

    byPackage[target.packageKey] = {
      packageKey: target.packageKey,
      searchTerms: target.terms,
      reachabilityVerdict,
      reachabilityReason,
      blastScore,
      blastRiskTier,
      sinkFiles: [...target.sinkFiles],
      directCallers: [...directCallers].slice(0, 12),
      reachingEndpoints: endpoints.slice(0, 10),
      majorUpgradeFailureHints: getMajorFailureHints(target.packageKey),
      codeMatches: target.codeMatches,
      runtimeConfigMatches: target.runtimeConfigMatches
    };
  }

  return {
    existingTestFiles,
    zeroTestRepoWarning: existingTestFiles === 0 ? 'STOP-003: Zero test files found; author runnable baseline tests first (testsExecuted >= 1).' : null,
    testExemplar,
    dynamicWarnings,
    cacheStats: { cacheHits, scannedFiles },
    byPackage
  };
}

export function scanCallSitesLite(repoDir, { packageKey = null, symbols = [], contextLines = 12, maxSnippets = 15 } = {}) {
  const pkgList = packageKey ? [packageKey] : [];
  const batch = scanBatchPackagesLite(repoDir, pkgList, {
    symbolsByPackage: packageKey ? { [packageKey]: symbols } : {},
    contextLines,
    maxSnippets
  });
  const single = packageKey ? batch.byPackage[packageKey] : null;
  return {
    searchTerms: single ? single.searchTerms : [],
    reachabilityVerdict: single ? single.reachabilityVerdict : 'POTENTIALLY_REACHABLE',
    reachabilityReason: single ? single.reachabilityReason : 'Fail-closed default in lite scan (no package filter provided).',
    blastScore: single ? single.blastScore : 0,
    blastRiskTier: single ? single.blastRiskTier : 'LOW',
    directCallers: single ? single.directCallers : [],
    reachingEndpoints: single ? single.reachingEndpoints : [],
    majorUpgradeFailureHints: single ? single.majorUpgradeFailureHints : [],
    existingTestFiles: batch.existingTestFiles,
    zeroTestRepoWarning: batch.zeroTestRepoWarning,
    testExemplar: batch.testExemplar,
    codeMatches: single ? single.codeMatches : [],
    runtimeConfigMatches: single ? single.runtimeConfigMatches : [],
    dynamicWarnings: batch.dynamicWarnings
  };
}

export function runLiteScan({ repoDir = '.', packageKey = null, packages = null, triageJsonPath = null, symbols = [], contextLines = 12, m2RepoDir = null } = {}) {
  const inventory = inventoryRepoLite(repoDir, { m2RepoDir });
  let multiPkgs = Array.isArray(packages) && packages.length > 0 ? packages : null;
  if (!multiPkgs && triageJsonPath && fs.existsSync(path.resolve(triageJsonPath))) {
    const tri = JSON.parse(fs.readFileSync(path.resolve(triageJsonPath), 'utf8'));
    multiPkgs = [...new Set((tri.findings || []).map((f) => f.packageKey).filter(Boolean))];
  }
  if (multiPkgs && multiPkgs.length > 0) {
    const batchReachability = scanBatchPackagesLite(repoDir, multiPkgs, { contextLines });
    const first = batchReachability.byPackage[multiPkgs[0]] || null;
    return {
      mode: 'LITE_SCAN_BATCH',
      repoDir: path.resolve(repoDir),
      inventory,
      cacheStats: batchReachability.cacheStats,
      reachability: first
        ? {
            ...first,
            existingTestFiles: batchReachability.existingTestFiles,
            zeroTestRepoWarning: batchReachability.zeroTestRepoWarning,
            testExemplar: batchReachability.testExemplar,
            dynamicWarnings: batchReachability.dynamicWarnings
          }
        : scanCallSitesLite(repoDir, { contextLines }),
      batchReachability
    };
  }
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
  let packages = flags.packages ? String(flags.packages).split(',').map((s) => s.trim()).filter(Boolean) : null;
  if (!packages && flags['triage-json'] && fs.existsSync(path.resolve(flags['triage-json']))) {
    const tri = JSON.parse(fs.readFileSync(path.resolve(flags['triage-json']), 'utf8'));
    packages = [...new Set((tri.findings || []).map((f) => f.packageKey).filter(Boolean))];
  }
  const result = runLiteScan({
    repoDir,
    packageKey: flags.package || null,
    packages,
    symbols,
    contextLines,
    m2RepoDir: flags['m2-repo'] || null
  });
  const json = JSON.stringify(result, null, 2);
  if (flags.out) {
    fs.mkdirSync(path.dirname(path.resolve(flags.out)), { recursive: true });
    fs.writeFileSync(path.resolve(flags.out), json + '\n', 'utf8');
  }
  process.stdout.write(json + '\n');
}
