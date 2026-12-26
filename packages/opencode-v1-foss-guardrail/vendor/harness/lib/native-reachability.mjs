import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { normalizeRelPath } from './state-machine.mjs';
import { resolveGraphBounds } from './graph-bounds.mjs';
import { buildSanitizedSubprocessEnv, spawnAsync } from './exec-async.mjs';

/**
 * Framework auto-configuration map:
 * Prevents false-positive UNREACHABLE (Track A OpenVEX) when a web/DI framework
 * implicitly wires and executes a library at runtime without explicit user imports.
 */
const FRAMEWORK_AUTOCONFIG_DEPS = {
  'java-maven': {
    frameworkMarkers: ['org.springframework.boot:spring-boot-starter', 'org.springframework.boot:spring-boot-starter-web'],
    implicitPackages: [
      'com.fasterxml.jackson.core:jackson-databind',
      'org.apache.tomcat.embed:tomcat-embed-core',
      'org.springframework:spring-webmvc',
      'org.springframework:spring-web',
      'ch.qos.logback:logback-classic'
    ]
  },
  'java-gradle': {
    frameworkMarkers: ['org.springframework.boot:spring-boot-starter', 'org.springframework.boot:spring-boot-starter-web'],
    implicitPackages: [
      'com.fasterxml.jackson.core:jackson-databind',
      'org.apache.tomcat.embed:tomcat-embed-core',
      'org.springframework:spring-webmvc',
      'ch.qos.logback:logback-classic'
    ]
  },
  'python-pip': {
    frameworkMarkers: ['flask'],
    implicitPackages: ['werkzeug', 'itsdangerous', 'click']
  },
  'node-npm': {
    frameworkMarkers: ['express'],
    implicitPackages: ['body-parser', 'path-to-regexp', 'serve-static', 'send']
  }
};

const UNIVERSAL_DYNAMIC_LOADERS = {
  java: [
    { kind: 'dynamic-classload', re: /\bClass\.forName\s*\(/ },
    { kind: 'dynamic-classload', re: /\bClassLoader[\s\S]{0,40}\.loadClass\s*\(/ },
    { kind: 'spi-loader', re: /\bServiceLoader\.load\s*\(/ },
    { kind: 'script-engine', re: /\bScriptEngineManager\b/ }
  ],
  python: [
    { kind: 'dynamic-import', re: /\bimportlib\.import_module\s*\(/ },
    { kind: 'dynamic-import', re: /\b__import__\s*\(/ }
  ],
  js: [
    { kind: 'dynamic-require', re: /\brequire\s*\(\s*[^'"`\s)]/ },
    { kind: 'dynamic-import', re: /\bimport\s*\(\s*[^'"`\s)]/ },
    { kind: 'dynamic-eval', re: /\bnew\s+Function\s*\(/ },
    { kind: 'dynamic-vm', re: /\bvm\.runIn(?:Context|NewContext|ThisContext)\s*\(/ }
  ]
};

const DESERIALIZATION_SINKS = {
  java: [
    { kind: 'deserialization-sink', re: /\bObjectInputStream\b/ },
    { kind: 'deserialization-sink', re: /\bXMLDecoder\b/ }
  ],
  python: [
    { kind: 'deserialization-sink', re: /\bpickle\.loads?\s*\(/ },
    { kind: 'deserialization-sink', re: /\byaml\.(?:unsafe_)?load\s*\(/ }
  ],
  js: []
};

const RESOLVED_GRAPH_SOURCES = new Set([
  'mvn-dependency-tree',
  'maven-dependency-tree',
  'package-lock.json',
  'pnpm-lock.yaml',
  'yarn.lock',
  'pipdeptree',
  'poetry.lock',
  'go.sum',
  'go-sum-lockfile',
  'Cargo.lock',
  'cargo-lockfile',
  'Gemfile.lock',
  'composer.lock'
]);

const IGNORE_DIRS = new Set([
  '.git',
  'node_modules',
  'target',
  'build',
  'dist',
  'coverage',
  '.venv',
  'venv',
  '__pycache__',
  '.pytest_cache',
  '.foss-remediator',
  '.opencode',
  'remediation-reference'
]);

function langFamilyForEcosystem(ecosystem) {
  const eco = String(ecosystem || '').toLowerCase();
  if (eco.startsWith('java')) return 'java';
  if (eco.startsWith('python')) return 'python';
  if (eco.startsWith('node')) return 'js';
  return 'generic';
}

function isTestPath(relPath) {
  const norm = normalizeRelPath(relPath).toLowerCase();
  return (
    /(^|\/)(test|tests|__tests__|spec|specs|remediation-reference)\//i.test(norm) ||
    /(test|tests|spec)\.(java|kt|ts|tsx|js|jsx|mjs|cjs|py|go|cs|rb|php)$/i.test(norm) ||
    /(^|\/)test_[^/]+\.py$/i.test(norm)
  );
}

function isDeserializationCve(finding) {
  const blob = [
    finding?.title,
    finding?.remediationNotes,
    finding?.iqDetail?.cwe,
    ...(finding?.vulnerableSymbols || [])
  ]
    .filter(Boolean)
    .join(' ');
  return /CWE-502|deserializ|InvokerTransformer|ObjectInputStream|gadget/i.test(blob);
}

function walkRepoFiles(rootDir, predicate, acc = []) {
  if (!fs.existsSync(rootDir)) return acc;
  for (const entry of fs.readdirSync(rootDir, { withFileTypes: true })) {
    if (IGNORE_DIRS.has(entry.name)) continue;
    const full = path.join(rootDir, entry.name);
    if (entry.isDirectory()) walkRepoFiles(full, predicate, acc);
    else if (entry.isFile() && predicate(full, entry.name)) acc.push(full);
  }
  return acc;
}

export function checkFrameworkAutoConfigRisk({ ecosystem, finding, inventory = null }) {
  const spec = FRAMEWORK_AUTOCONFIG_DEPS[ecosystem];
  if (!spec || !finding?.packageKey) return { autoConfigured: false, reason: null };

  const pkgLower = String(finding.packageKey).toLowerCase();
  if (!spec.implicitPackages.some((p) => p.toLowerCase() === pkgLower)) {
    return { autoConfigured: false, reason: null };
  }

  const installedKeys = new Set(
    (inventory?.components || []).map((c) => (c.group ? `${c.group}:${c.name}` : c.name).toLowerCase())
  );
  const matchedFramework = spec.frameworkMarkers.find((m) =>
    Array.from(installedKeys).some((k) => k === m.toLowerCase() || k.startsWith(`${m.toLowerCase()}`))
  );
  if (!matchedFramework) {
    return { autoConfigured: false, reason: null };
  }

  return {
    autoConfigured: true,
    framework: matchedFramework,
    reason: `Framework auto-configuration guard: '${matchedFramework}' implicitly wires '${finding.packageKey}' at runtime even without direct user imports; conservatively upgraded from UNREACHABLE to POTENTIALLY_REACHABLE.`
  };
}

/**
 * Layer 1: Scans non-code runtime assets (XML, YAML, properties, SPI META-INF/services,
 * Jinja2/HTML/Thymeleaf templates, bundler plugin configs) so non-code references are never missed.
 */
export function scanNonCodeAssets(repoDir, finding, { ecosystem = null, scanContext = null } = {}) {
  const prefixes = (finding?.importPrefixes || []).filter(Boolean);
  const pkgShort = finding?.packageKey
    ? finding.packageKey.includes(':')
      ? finding.packageKey.split(':')[1]
      : finding.packageKey
    : null;
  const searchTokens = Array.from(new Set([...prefixes, finding?.packageKey, pkgShort].filter((t) => t && t.length >= 3)));
  const symRes = (finding?.vulnerableSymbols || []).map((s) => new RegExp(s));

  const assetEntries = scanContext
    ? scanContext.getOrCompute('nonCodeAssets', () =>
        walkRepoFiles(repoDir, (full, name) => {
          const rel = normalizeRelPath(path.relative(repoDir, full));
          if (isTestPath(rel)) return false;
          if (/^(pom\.xml|package\.json|package-lock\.json|requirements\.txt|README\.md)$/i.test(name)) return false;
          return (
            /\.(xml|ya?ml|properties|factories|imports|html|htm|jinja|jinja2|j2|ftl|jsp)$/i.test(name) ||
            rel.includes('META-INF/services/') ||
            /^(vite|webpack|babel|postcss|eslint)\.config\.(js|mjs|cjs|ts)$/i.test(name)
          );
        }).map((absFile) => {
          const rel = normalizeRelPath(path.relative(repoDir, absFile));
          return {
            rel,
            isTemplate: /\.(html|htm|jinja|jinja2|j2|ftl|jsp)$/i.test(rel),
            lines: fs.readFileSync(absFile, 'utf8').split(/\r?\n/)
          };
        })
      )
    : walkRepoFiles(repoDir, (full, name) => {
        const rel = normalizeRelPath(path.relative(repoDir, full));
        if (isTestPath(rel)) return false;
        if (/^(pom\.xml|package\.json|package-lock\.json|requirements\.txt|README\.md)$/i.test(name)) return false;
        return (
          /\.(xml|ya?ml|properties|factories|imports|html|htm|jinja|jinja2|j2|ftl|jsp)$/i.test(name) ||
          rel.includes('META-INF/services/') ||
          /^(vite|webpack|babel|postcss|eslint)\.config\.(js|mjs|cjs|ts)$/i.test(name)
        );
      }).map((absFile) => {
        const rel = normalizeRelPath(path.relative(repoDir, absFile));
        return {
          rel,
          isTemplate: /\.(html|htm|jinja|jinja2|j2|ftl|jsp)$/i.test(rel),
          lines: fs.readFileSync(absFile, 'utf8').split(/\r?\n/)
        };
      });

  const hits = [];
  for (const { rel, isTemplate, lines } of assetEntries) {
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (isTemplate && symRes.length > 0 && symRes.some((re) => re.test(line))) {
        hits.push({ file: rel, line: i + 1, snippet: line.trim(), kind: 'template-vulnerable-symbol', severity: 'REACHABLE' });
      } else if (!isTemplate && searchTokens.some((tok) => line.includes(tok))) {
        // Avoid noisy matches on generic maven coordinates in non-config XML unless prefix/SPI matches
        if (prefixes.some((p) => line.includes(p)) || rel.includes('META-INF/services/') || /\.config\./i.test(rel) || /\.ya?ml$|\.properties$/i.test(rel)) {
          hits.push({ file: rel, line: i + 1, snippet: line.trim(), kind: 'config-or-spi-ref', severity: 'POTENTIALLY_REACHABLE' });
        }
      }
    }
  }
  return hits;
}

/**
 * Layer 2: Multi-hop cross-file call-graph & re-export propagation using repo-map.json.
 * Catches the classic false-UNREACHABLE trap where File A imports/wraps/re-exports the library
 * and File B imports File A and invokes the vulnerable function without importing the library directly.
 */
export function analyzeCrossFilePropagation({ repoDir, repoMap, finding, baseReachability, scanContext = null }) {
  if (!repoMap?.files?.length) return { hits: [], reexportHits: [] };
  const symRes = (finding?.vulnerableSymbols || []).map((s) => new RegExp(s));
  const prefixes = (finding?.importPrefixes?.length ? finding.importPrefixes : [finding?.packageKey]).filter(Boolean);

  // Identify seed files that import/reference the target library directly
  const directImportFiles = new Set(
    (baseReachability?.evidence || [])
      .filter((e) => e.kind === 'import-or-ref' && e.file)
      .map((e) => normalizeRelPath(e.file))
  );
  if (directImportFiles.size === 0) return { hits: [], reexportHits: [] };

  const reexportHits = [];
  for (const rel of directImportFiles) {
    let text = scanContext ? scanContext.getText(rel) : null;
    if (text == null && !scanContext) {
      const abs = path.resolve(repoDir, rel);
      if (!fs.existsSync(abs)) continue;
      text = fs.readFileSync(abs, 'utf8');
    }
    if (text == null) continue;
    const isReexport = prefixes.some((p) => {
      const esc = p.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      return (
        new RegExp(`export\\s+(?:\\*|\\{[^}]+\\})\\s+from\\s+['"]${esc}`, 'i').test(text) ||
        new RegExp(`module\\.exports\\s*=\\s*require\\s*\\(\\s*['"]${esc}`, 'i').test(text) ||
        new RegExp(`from\\s+${esc}\\s+import\\s+\\*`, 'i').test(text)
      );
    });
    if (isReexport) {
      reexportHits.push({
        file: rel,
        line: 1,
        snippet: `Re-exports ${prefixes[0]} — callers may invoke vulnerable symbols indirectly`,
        kind: 'cross-file-reexport'
      });
    }
  }

  // Hard-bounded BFS through repoMap callers of directImportFiles (prevents barrel/hub files
  // imported by 10,000+ files from exploding memory or loading gigabytes into scanContext!)
  const crossBounds = resolveGraphBounds('cross-file');
  const visited = new Set(directImportFiles);
  let frontier = Array.from(directImportFiles).slice(0, crossBounds.maxVisitedNodes);
  const callerCandidates = new Set();
  const stemIndex =
    scanContext && typeof scanContext.getStemToImporters === 'function' ? scanContext.getStemToImporters() : null;
  let truncatedByGraphBound = directImportFiles.size > crossBounds.maxVisitedNodes;

  for (let hop = 0; hop < crossBounds.maxDepth && frontier.length > 0; hop++) {
    const nextFrontier = [];
    for (const seed of frontier) {
      if (visited.size >= crossBounds.maxVisitedNodes) {
        truncatedByGraphBound = true;
        break;
      }
      const seedStem = path.basename(seed, path.extname(seed));
      if (stemIndex) {
        let branchCnt = 0;
        for (const importerPath of stemIndex.get(seedStem) || []) {
          if (branchCnt >= crossBounds.maxBranchesPerNode || visited.size >= crossBounds.maxVisitedNodes) {
            truncatedByGraphBound = true;
            break;
          }
          if (visited.has(importerPath)) continue;
          visited.add(importerPath);
          callerCandidates.add(importerPath);
          nextFrontier.push(importerPath);
          branchCnt += 1;
        }
      } else {
        let branchCnt = 0;
        for (const f of repoMap.files) {
          if (branchCnt >= crossBounds.maxBranchesPerNode || visited.size >= crossBounds.maxVisitedNodes) {
            truncatedByGraphBound = true;
            break;
          }
          if (String(f.role || '').toLowerCase() === 'test' || visited.has(f.path)) continue;
          const importsSeed = (f.imports || []).some(
            (imp) =>
              imp.includes(seedStem) ||
              imp.endsWith(`/${seedStem}`) ||
              imp.endsWith(`.${seedStem}`)
          );
          if (importsSeed) {
            visited.add(f.path);
            callerCandidates.add(f.path);
            nextFrontier.push(f.path);
            branchCnt += 1;
          }
        }
      }
    }
    frontier = nextFrontier;
  }

  const hits = [];
  if (symRes.length > 0) {
    for (const callerRel of callerCandidates) {
      let lines = scanContext ? scanContext.getLines(callerRel) : null;
      if (lines == null && !scanContext) {
        const abs = path.resolve(repoDir, callerRel);
        if (!fs.existsSync(abs)) continue;
        lines = fs.readFileSync(abs, 'utf8').split(/\r?\n/);
      }
      if (!lines) continue;
      let inBlockComment = false;
      lines.forEach((rawLine, idx) => {
        let code = String(rawLine || '');
        if (inBlockComment) {
          const endIdx = code.indexOf('*/');
          if (endIdx < 0) return;
          code = code.slice(endIdx + 2);
          inBlockComment = false;
        }
        code = code.replace(/\/\*[\s\S]*?\*\//g, '');
        const openIdx = code.indexOf('/*');
        if (openIdx >= 0) {
          code = code.slice(0, openIdx);
          inBlockComment = true;
        }
        // Strip single-line comments (// and # for Python/Ruby)
        code = code.replace(/\/\/.*$/, '').replace(/(?:^|\s)#.*$/, '');
        if (!code.trim()) return;
        if (symRes.some((re) => re.test(code))) {
          hits.push({
            file: callerRel,
            line: idx + 1,
            snippet: rawLine.trim(),
            kind: 'cross-file-vulnerable-symbol'
          });
        }
      });
    }
  }

  return {
    hits,
    reexportHits,
    truncatedByGraphBound,
    traversalBounds: {
      maxHops: crossBounds.maxDepth,
      maxVisitedNodes: crossBounds.maxVisitedNodes,
      visitedCount: visited.size
    }
  };
}

/**
 * Layer 3: Scans production source files for unresolved dynamic loaders (Class.forName,
 * ServiceLoader, importlib, dynamic require/import) and deserialization sinks (ObjectInputStream,
 * XMLDecoder, pickle) for deserialization/gadget CVEs.
 */
export function scanDynamicAndDeserializationSinks(repoDir, finding, { ecosystem = null, scanContext = null } = {}) {
  const family = langFamilyForEcosystem(ecosystem);
  const loaderRules = UNIVERSAL_DYNAMIC_LOADERS[family] || [];
  const includeDeser = isDeserializationCve(finding);
  const deserRules = includeDeser ? DESERIALIZATION_SINKS[family] || [] : [];
  const allRules = [...loaderRules, ...deserRules];
  if (allRules.length === 0) return [];

  const extRe =
    family === 'java'
      ? /\.(java|kt)$/i
      : family === 'python'
        ? /\.py$/i
        : family === 'js'
          ? /\.(js|jsx|ts|tsx|mjs|cjs|mts|cts)$/i
          : null;
  if (!extRe) return [];

  const computeHits = () => {
    const sourceEntries = scanContext
      ? scanContext.getOrCompute(`prodSources:${family}`, () =>
          walkRepoFiles(repoDir, (full, name) => {
            const rel = normalizeRelPath(path.relative(repoDir, full));
            return extRe.test(name) && !isTestPath(rel);
          }).map((absFile) => ({
            rel: normalizeRelPath(path.relative(repoDir, absFile)),
            lines: fs.readFileSync(absFile, 'utf8').split(/\r?\n/)
          }))
        )
      : walkRepoFiles(repoDir, (full, name) => {
          const rel = normalizeRelPath(path.relative(repoDir, full));
          return extRe.test(name) && !isTestPath(rel);
        }).map((absFile) => ({
          rel: normalizeRelPath(path.relative(repoDir, absFile)),
          lines: fs.readFileSync(absFile, 'utf8').split(/\r?\n/)
        }));

    const hits = [];
    for (const { rel, lines } of sourceEntries) {
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        if (/^\s*(\/\/|#|\/\*|\*)/.test(line)) continue;
        for (const rule of allRules) {
          if (rule.re.test(line)) {
            hits.push({ file: rel, line: i + 1, snippet: line.trim(), kind: rule.kind });
          }
        }
      }
    }
    return hits;
  };

  return scanContext ? scanContext.getOrCompute(`dynamicHits:${family}:${includeDeser ? '1' : '0'}`, computeHits) : computeHits();
}

/**
 * Layer 5a: Zero-dependency runtime class/module load log parsers for JDK, Python, and Node.
 */
export function parseJvmClassLoadLog(logText) {
  const classes = new Set();
  for (const line of String(logText || '').split(/\r?\n/)) {
    // JDK 11+ -Xlog:class+load=info -> [0.123s][info][class,load] org.apache.commons.io.FilenameUtils source: ...
    let m = line.match(/\[class,load\]\s+([a-zA-Z0-9_$.]+)/);
    if (m) classes.add(m[1]);
    // JDK 8 -verbose:class -> [Loaded org.apache.commons.io.FilenameUtils from file:/...]
    m = line.match(/\[Loaded\s+([a-zA-Z0-9_$.]+)\s+from\b/);
    if (m) classes.add(m[1]);
  }
  return Array.from(classes);
}

/**
 * Layer 5a-ext (v6.0-C): Zero-dependency Java Flight Recorder (JFR JSON) & eBPF / Cilium Tetragon
 * runtime telemetry parsers. Extracts actually loaded classes, shared libs/JARs, and executed methods
 * from production/staging profiles without running heavy instrumentation agents.
 */
export function parseJfrAndEbpfRuntimeTrace(traceInput) {
  const loadedClasses = new Set();
  const loadedModules = new Set();
  const executedSymbols = new Set();
  let jfrEvents = 0;
  let ebpfEvents = 0;

  const inspectObject = (obj) => {
    if (!obj || typeof obj !== 'object') return;

    // 1. Java Flight Recorder (`jfr print --json`) container
    const events = Array.isArray(obj.recording?.events)
      ? obj.recording.events
      : Array.isArray(obj.events)
        ? obj.events
        : [obj];

    for (const ev of events) {
      if (!ev || typeof ev !== 'object') continue;
      const evType = String(ev.type || ev.eventType || '');
      const vals = ev.values || ev;

      // JFR events: jdk.ClassLoad, jdk.ClassDefine, jdk.ExecutionSample, jdk.MethodSample, jdk.NativeLibrary
      if (/^jdk\./i.test(evType) || vals?.loadedClass || vals?.stackTrace?.frames) {
        jfrEvents++;
        const clsName = vals?.loadedClass?.name || vals?.definedClass?.name || vals?.class?.name;
        if (clsName) {
          loadedClasses.add(String(clsName).replace(/\//g, '.'));
        }
        if (evType === 'jdk.NativeLibrary' && vals?.name) {
          loadedModules.add(String(vals.name));
        }
        const frames = Array.isArray(vals?.stackTrace?.frames) ? vals.stackTrace.frames : [];
        for (const fr of frames) {
          const typeName = fr?.method?.type?.name || fr?.className || '';
          const methodName = fr?.method?.name || fr?.methodName || '';
          if (typeName) loadedClasses.add(String(typeName).replace(/\//g, '.'));
          if (typeName && methodName) {
            executedSymbols.add(`${String(typeName).replace(/\//g, '.')}.${methodName}`);
          } else if (methodName) {
            executedSymbols.add(String(methodName));
          }
        }
        continue;
      }

      // eBPF / Cilium Tetragon events: process_kprobe, process_uprobe, process_loader, process_exec
      const tetragon = ev.process_kprobe || ev.process_uprobe || ev.process_loader || ev.process_exec || null;
      if (tetragon || Array.isArray(ev.loaded_libs) || Array.isArray(ev.uprobe_symbols)) {
        ebpfEvents++;
        if (tetragon?.function_name) executedSymbols.add(String(tetragon.function_name));
        if (tetragon?.symbol) executedSymbols.add(String(tetragon.symbol));
        if (tetragon?.path) loadedModules.add(String(tetragon.path));
        if (tetragon?.binary) loadedModules.add(String(tetragon.binary));
        if (tetragon?.process?.binary) loadedModules.add(String(tetragon.process.binary));
        for (const arg of Array.isArray(tetragon?.args) ? tetragon.args : []) {
          const p = arg?.file_arg?.path || arg?.string_arg || null;
          if (p && /\.(jar|so|py|js|mjs|cjs|dll|dylib|class)$/i.test(String(p))) {
            loadedModules.add(String(p));
          }
        }
        for (const lib of Array.isArray(ev.loaded_libs) ? ev.loaded_libs : []) {
          loadedModules.add(String(lib));
        }
        for (const sym of Array.isArray(ev.uprobe_symbols) ? ev.uprobe_symbols : []) {
          executedSymbols.add(String(sym));
        }
      }
    }
  };

  if (typeof traceInput === 'string') {
    const trimmed = traceInput.trim();
    if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
      try {
        const parsed = JSON.parse(trimmed);
        if (Array.isArray(parsed)) parsed.forEach(inspectObject);
        else inspectObject(parsed);
      } catch {
        // Try NDJSON (common for Cilium Tetragon `tetra getevents -o json`)
        for (const line of trimmed.split(/\r?\n/)) {
          const l = line.trim();
          if (!l.startsWith('{')) continue;
          try {
            inspectObject(JSON.parse(l));
          } catch {
            // ignore non-JSON line
          }
        }
      }
    }
  } else if (Array.isArray(traceInput)) {
    traceInput.forEach(inspectObject);
  } else if (traceInput && typeof traceInput === 'object') {
    inspectObject(traceInput);
  }

  const recognized = jfrEvents > 0 || ebpfEvents > 0;
  const source =
    jfrEvents > 0 && ebpfEvents > 0
      ? 'jfr+ebpf-tetragon'
      : jfrEvents > 0
        ? 'jfr-json'
        : ebpfEvents > 0
          ? 'ebpf-tetragon'
          : null;

  return {
    recognized,
    source,
    eventCount: jfrEvents + ebpfEvents,
    loadedClasses: Array.from(loadedClasses),
    loadedModules: Array.from(loadedModules),
    executedSymbols: Array.from(executedSymbols)
  };
}

export function parseRuntimeTraceInput(traceInput) {
  if (!traceInput) return null;
  // First attempt structured JFR JSON / eBPF Tetragon parsing
  const jfrEbpf = parseJfrAndEbpfRuntimeTrace(traceInput);
  if (jfrEbpf.recognized) {
    return {
      source: jfrEbpf.source,
      loadedClasses: jfrEbpf.loadedClasses,
      loadedModules: jfrEbpf.loadedModules,
      executedSymbols: jfrEbpf.executedSymbols,
      eventCount: jfrEbpf.eventCount
    };
  }
  if (typeof traceInput === 'string') {
    const trimmed = traceInput.trim();
    if (trimmed.startsWith('{')) {
      try {
        return JSON.parse(trimmed);
      } catch {
        // treat as raw JVM/log text
      }
    }
    return {
      source: 'jvm-classload-log',
      loadedClasses: parseJvmClassLoadLog(trimmed),
      loadedModules: [],
      executedSymbols: []
    };
  }
  return traceInput;
}

/**
 * Layer 5b: Evaluates runtime empirical telemetry (JVM -Xlog:class+load, JVM agent, eBPF,
 * Python sys.modules, Node require.cache) against a CVE's package & vulnerable symbols.
 */
export function ingestRuntimeTrace(traceInput, { finding }) {
  const trace = parseRuntimeTraceInput(traceInput);
  if (!trace) return null;

  const loadedItems = [
    ...(trace.loadedClasses || []),
    ...(trace.loadedModules || []),
    ...(trace.executedSymbols || [])
  ].map(String);

  const prefixes = (finding?.importPrefixes?.length ? finding.importPrefixes : [finding?.packageKey]).filter(Boolean);
  const symRes = (finding?.vulnerableSymbols || []).map((s) => new RegExp(s));

  const matchedClasses = loadedItems.filter((item) =>
    prefixes.some((p) => item.toLowerCase().includes(p.toLowerCase()))
  );
  const matchedSymbols = (trace.executedSymbols || []).filter((sym) =>
    symRes.some((re) => re.test(String(sym)))
  );

  const runtimeLoaded = matchedClasses.length > 0 || matchedSymbols.length > 0;
  const observationWindowDays = trace.observationWindowDays ?? null;

  return {
    tool: trace.source || 'runtime-telemetry',
    runtimeLoaded,
    runtimeVerifiedZeroLoads: !runtimeLoaded && loadedItems.length > 0,
    matchedClasses: matchedClasses.slice(0, 10),
    matchedSymbols: matchedSymbols.slice(0, 10),
    observationWindowDays,
    detail: runtimeLoaded
      ? `Runtime telemetry (${trace.source || 'agent'}) confirmed ${matchedClasses.length || matchedSymbols.length} loaded/executed vulnerable class(es)/symbol(s): ${[...matchedSymbols, ...matchedClasses].slice(0, 3).join(', ')}`
      : `Runtime telemetry (${trace.source || 'agent'}${observationWindowDays ? `, ${observationWindowDays}d window` : ''}) observed ${loadedItems.length} loaded class(es)/module(s) with 0 matches for ${prefixes.join(', ')}.`
  };
}

function extractJsonObjectsFromStream(text) {
  const objs = [];
  const str = String(text || '');
  let depth = 0;
  let start = -1;
  let inString = false;
  let escaped = false;
  for (let i = 0; i < str.length; i++) {
    const ch = str[i];
    if (inString) {
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') {
      inString = true;
      continue;
    }
    if (ch === '{') {
      if (depth === 0) start = i;
      depth += 1;
    } else if (ch === '}') {
      depth -= 1;
      if (depth === 0 && start >= 0) {
        try {
          objs.push(JSON.parse(str.slice(start, i + 1)));
        } catch {
          // ignore malformed fragment
        }
        start = -1;
      }
    }
  }
  return objs;
}

export function parseGoVulnCheckOutput(stdout, cveId) {
  const upper = String(cveId || '').toUpperCase();
  if (!upper || !stdout) {
    return { reachable: false, matchedOsvIds: [] };
  }
  const objs = extractJsonObjectsFromStream(stdout);
  const matchedOsvIds = new Set([upper]);
  for (const obj of objs) {
    const osv = obj?.osv;
    if (!osv || typeof osv !== 'object') continue;
    const idUpper = String(osv.id || '').toUpperCase();
    const aliases = Array.isArray(osv.aliases) ? osv.aliases.map((a) => String(a).toUpperCase()) : [];
    if (idUpper === upper || aliases.includes(upper)) {
      if (idUpper) matchedOsvIds.add(idUpper);
    }
  }
  let reachable = false;
  for (const obj of objs) {
    const finding = obj?.finding;
    if (!finding || typeof finding !== 'object') continue;
    const findingOsv = String(finding.osv || finding.cve || '').toUpperCase();
    if (!matchedOsvIds.has(findingOsv)) continue;
    const trace = Array.isArray(finding.trace) ? finding.trace : [];
    const hasTraceCallStack = trace.some(
      (frame) =>
        Boolean(frame?.function) ||
        Boolean(frame?.position) ||
        (Array.isArray(frame?.frames) && frame.frames.length > 0)
    );
    const hasTopFrames = Array.isArray(finding.frames) && finding.frames.length > 0;
    if (hasTraceCallStack || hasTopFrames) {
      reachable = true;
      break;
    }
  }
  return { reachable, matchedOsvIds: Array.from(matchedOsvIds) };
}

function tryGoVulnCheck(repoDir, cveId, { spawnImpl = spawnSync, timeoutMs = 15000 } = {}) {
  try {
    const res = spawnImpl('govulncheck', ['-json', './...'], {
      cwd: repoDir,
      encoding: 'utf8',
      env: buildSanitizedSubprocessEnv(process.env),
      timeout: timeoutMs,
      shell: false
    });
    if (res.error || !res.stdout) return null;
    const upper = String(cveId || '').toUpperCase();
    const parsed = parseGoVulnCheckOutput(res.stdout, upper);
    return {
      tool: 'govulncheck',
      executed: true,
      reachable: parsed.reachable,
      detail: parsed.reachable
        ? `govulncheck confirmed call-stack reachability for ${upper}`
        : `govulncheck did not find an active call stack for ${upper}`
    };
  } catch {
    return null;
  }
}

function tryJavaJdeps(repoDir, finding, { spawnImpl = spawnSync, timeoutMs = 10000 } = {}) {
  const classesDir = path.join(repoDir, 'target', 'classes');
  if (!fs.existsSync(classesDir)) return null;
  const prefixes = finding?.importPrefixes || [];
  if (prefixes.length === 0) return null;
  try {
    const res = spawnImpl('jdeps', ['-verbose:class', classesDir], {
      cwd: repoDir,
      encoding: 'utf8',
      env: buildSanitizedSubprocessEnv(process.env),
      timeout: timeoutMs,
      shell: false
    });
    if (res.error || res.status !== 0 || !res.stdout) return null;
    const matched = prefixes.some((p) => res.stdout.includes(p));
    return {
      tool: 'jdeps',
      executed: true,
      packageReferencedInBytecode: matched,
      detail: matched
        ? `jdeps bytecode analysis confirmed compiled classes reference ${prefixes.join(', ')}`
        : `jdeps bytecode analysis found 0 references to ${prefixes.join(', ')} in target/classes`
    };
  } catch {
    return null;
  }
}

async function tryGoVulnCheckAsync(repoDir, cveId, { timeoutMs = 15000, scanContext = null } = {}) {
  try {
    const stdout = scanContext
      ? await scanContext.getOrCompute('native:govulncheck', async () => {
          const res = await spawnAsync('govulncheck', ['-json', './...'], { cwd: repoDir, timeoutMs });
          return !res.error && res.stdout ? res.stdout : null;
        })
      : await (async () => {
          const res = await spawnAsync('govulncheck', ['-json', './...'], { cwd: repoDir, timeoutMs });
          return !res.error && res.stdout ? res.stdout : null;
        })();
    if (!stdout) return null;
    const upper = String(cveId || '').toUpperCase();
    const parsed = parseGoVulnCheckOutput(stdout, upper);
    return {
      tool: 'govulncheck',
      executed: true,
      reachable: parsed.reachable,
      detail: parsed.reachable
        ? `govulncheck confirmed call-stack reachability for ${upper}`
        : `govulncheck did not find an active call stack for ${upper}`
    };
  } catch {
    return null;
  }
}

async function tryJavaJdepsAsync(repoDir, finding, { timeoutMs = 10000, scanContext = null } = {}) {
  const classesDir = path.join(repoDir, 'target', 'classes');
  if (!fs.existsSync(classesDir)) return null;
  const prefixes = finding?.importPrefixes || [];
  if (prefixes.length === 0) return null;
  try {
    const stdout = scanContext
      ? await scanContext.getOrCompute('native:jdeps', async () => {
          const res = await spawnAsync('jdeps', ['-verbose:class', classesDir], { cwd: repoDir, timeoutMs });
          return !res.error && res.status === 0 && res.stdout ? res.stdout : null;
        })
      : await (async () => {
          const res = await spawnAsync('jdeps', ['-verbose:class', classesDir], { cwd: repoDir, timeoutMs });
          return !res.error && res.status === 0 && res.stdout ? res.stdout : null;
        })();
    if (!stdout) return null;
    const matched = prefixes.some((p) => stdout.includes(p));
    return {
      tool: 'jdeps',
      executed: true,
      packageReferencedInBytecode: matched,
      detail: matched
        ? `jdeps bytecode analysis confirmed compiled classes reference ${prefixes.join(', ')}`
        : `jdeps bytecode analysis found 0 references to ${prefixes.join(', ')} in target/classes`
    };
  } catch {
    return null;
  }
}

/**
 * Non-blocking async version of enhanceReachability(): runs Layer 4 native tools
 * (`govulncheck`, `jdeps`) via `spawnAsync` without freezing the Node.js event loop,
 * caching 1x native tool output per repo via `scanContext`.
 */
export async function enhanceReachabilityAsync(opts) {
  const { repoDir, ecosystem, finding, enableNativeTools = false, scanContext = null } = opts || {};
  let precomputedNative = null;
  if (enableNativeTools) {
    if (ecosystem === 'go-mod') {
      precomputedNative = await tryGoVulnCheckAsync(repoDir, finding?.cveId, { scanContext });
    } else if (ecosystem === 'java-maven' || ecosystem === 'java-gradle') {
      precomputedNative = await tryJavaJdepsAsync(repoDir, finding, { scanContext });
    }
  }
  const base = enhanceReachability({ ...opts, enableNativeTools: false });
  if (!precomputedNative) return base;

  const enhancers = [...(base.enhancers || []), precomputedNative];
  let status = base.status;
  let confidence = base.confidence;
  const failClosedReasons = [...(base.failClosedReasons || [])];
  if (precomputedNative.tool === 'govulncheck' && precomputedNative.reachable) {
    status = 'REACHABLE';
    confidence = 0.98;
  } else if (
    precomputedNative.tool === 'jdeps' &&
    precomputedNative.packageReferencedInBytecode &&
    status === 'UNREACHABLE' &&
    (base.packageReferenceCount || 0) === 0
  ) {
    status = 'POTENTIALLY_REACHABLE';
    confidence = 0.85;
    failClosedReasons.push(precomputedNative.detail);
  }

  // Recompute fail-closed verdict flags whenever async native tools upgraded reachability status!
  let verdictLevel = base.verdictLevel;
  let vexEligible = base.vexEligible;
  let deadRemovalEligible = base.deadRemovalEligible;
  let proofSummary = base.proofSummary;
  if (status === 'REACHABLE') {
    verdictLevel = 'PROVEN_REACHABLE';
    vexEligible = false;
    deadRemovalEligible = false;
    proofSummary = `Proven reachable via ${precomputedNative.tool} (${precomputedNative.detail}; confidence ${Math.round(confidence * 100)}%).`;
  } else if (status === 'POTENTIALLY_REACHABLE') {
    verdictLevel = 'POTENTIALLY_REACHABLE';
    vexEligible = false;
    deadRemovalEligible = false;
    proofSummary = `Fail-closed POTENTIALLY_REACHABLE via ${precomputedNative.tool}: ${failClosedReasons[0] || precomputedNative.detail}.`;
  }
  return {
    ...base,
    status,
    verdictLevel,
    confidence,
    vexEligible,
    deadRemovalEligible,
    proofSummary,
    enhancers,
    failClosedReasons
  };
}

/**
 * 5-Layer Fail-Closed Reachability Engine:
 *   Layer 1: Non-code runtime assets (XML, YAML, properties, SPI META-INF/services, Jinja2/HTML templates, bundler configs)
 *   Layer 2: Multi-hop cross-file call-graph & re-export propagation via repo-map.json
 *   Layer 3: Universal dynamic-loading, reflection, deserialization & framework auto-configuration guard
 *   Layer 4: Optional native bytecode/AST analyzers (jdeps, govulncheck) + conservative external-tool union
 *   Layer 5: Optional runtime empirical verification (JVM -Xlog:class+load, JVM agent, eBPF, sys.modules)
 *
 * Guarantees fail-closed safety: any uncertainty upgrades UNREACHABLE -> POTENTIALLY_REACHABLE
 * and blocks unsafe Track A OpenVEX / Track B removal.
 */
export function enhanceReachability({
  repoDir,
  repoMap = null,
  ecosystem,
  finding,
  baseReachability,
  inventory = null,
  enableNativeTools = false,
  runtimeTrace = null,
  externalReachability = null,
  spawnImpl = spawnSync,
  scanContext = null,
  ontologySafety = null
}) {
  const evidence = [...(baseReachability?.evidence || [])];
  const enhancers = [];
  const failClosedReasons = [];
  if (baseReachability?.failClosedReason) failClosedReasons.push(baseReachability.failClosedReason);

  let status = baseReachability?.status || 'POTENTIALLY_REACHABLE';
  let confidence = baseReachability?.confidence ?? 0.6;
  let packageReferenceCount = baseReachability?.packageReferenceCount ?? 0;
  let symbolMatchCount = baseReachability?.symbolMatchCount ?? 0;

  // Layer 1: Non-code assets (templates, XML/YAML/properties, SPI, bundler configs)
  const assetHits = scanNonCodeAssets(repoDir, finding, { ecosystem, scanContext });
  if (assetHits.length > 0) {
    for (const h of assetHits) {
      if (!evidence.some((e) => e.file === h.file && e.line === h.line)) {
        evidence.push({ file: h.file, line: h.line, snippet: h.snippet, kind: h.kind });
      }
    }
    const templateSymbolHits = assetHits.filter((h) => h.severity === 'REACHABLE');
    if (templateSymbolHits.length > 0) {
      status = 'REACHABLE';
      symbolMatchCount += templateSymbolHits.length;
      packageReferenceCount += templateSymbolHits.length;
      confidence = Math.max(confidence, 0.95);
      enhancers.push({
        tool: 'layer1-noncode-asset-scan',
        detail: `Vulnerable template symbol detected in ${templateSymbolHits[0].file}:${templateSymbolHits[0].line}`
      });
    } else if (status === 'UNREACHABLE') {
      status = 'POTENTIALLY_REACHABLE';
      confidence = Math.min(confidence, 0.72);
      const reason = `Non-code runtime config/SPI reference found in ${assetHits[0].file}:${assetHits[0].line}`;
      failClosedReasons.push(reason);
      enhancers.push({ tool: 'layer1-noncode-asset-scan', detail: reason });
    }
  }

  // Layer 2: Multi-hop cross-file call-graph & re-export propagation (hard-bounded BFS, fail-closed on truncation)
  let crossFileTraversalBounds = null;
  if (repoMap) {
    const cross = analyzeCrossFilePropagation({ repoDir, repoMap, finding, baseReachability, scanContext });
    crossFileTraversalBounds = cross.traversalBounds
      ? { ...cross.traversalBounds, truncated: Boolean(cross.truncatedByGraphBound) }
      : null;
    if (cross.hits.length > 0) {
      status = 'REACHABLE';
      symbolMatchCount += cross.hits.length;
      confidence = Math.max(confidence, 0.93);
      for (const h of cross.hits) evidence.push(h);
      enhancers.push({
        tool: 'layer2-crossfile-callgraph',
        detail: `Vulnerable symbol invoked indirectly across files at ${cross.hits[0].file}:${cross.hits[0].line}`
      });
    } else if (cross.reexportHits.length > 0 && status === 'UNREACHABLE') {
      status = 'POTENTIALLY_REACHABLE';
      confidence = Math.min(confidence, 0.7);
      for (const h of cross.reexportHits) evidence.push(h);
      const reason = `Library is re-exported/wrapped in ${cross.reexportHits[0].file}; cannot prove callers do not invoke vulnerable symbols`;
      failClosedReasons.push(reason);
      enhancers.push({ tool: 'layer2-crossfile-callgraph', detail: reason });
    } else if (cross.truncatedByGraphBound && status === 'UNREACHABLE') {
      status = 'POTENTIALLY_REACHABLE';
      confidence = Math.min(confidence, 0.72);
      const reason = `Cross-file call-graph traversal hit safety bound (maxHops=${cross.traversalBounds?.maxHops}, maxVisitedNodes=${cross.traversalBounds?.maxVisitedNodes}) — fail closed from UNREACHABLE to POTENTIALLY_REACHABLE`;
      failClosedReasons.push(reason);
      enhancers.push({ tool: 'layer2-crossfile-callgraph-bounded', detail: reason });
    }
  }

  // Layer 3a: Framework auto-configuration safety guard
  let autoConfigGuard = null;
  if (status === 'UNREACHABLE') {
    const fw = checkFrameworkAutoConfigRisk({ ecosystem, finding, inventory });
    if (fw.autoConfigured) {
      status = 'POTENTIALLY_REACHABLE';
      confidence = Math.min(confidence, 0.72);
      autoConfigGuard = fw;
      failClosedReasons.push(fw.reason);
      enhancers.push({ tool: 'layer3-framework-autoconfig-guard', detail: fw.reason });
    }
  }

  // Layer 3b: Universal dynamic loading, reflection & deserialization sinks
  const dynamicHits = scanDynamicAndDeserializationSinks(repoDir, finding, { ecosystem, scanContext });
  if (dynamicHits.length > 0 && status === 'UNREACHABLE') {
    status = 'POTENTIALLY_REACHABLE';
    confidence = Math.min(confidence, 0.65);
    for (const h of dynamicHits.slice(0, 5)) evidence.push(h);
    const reason = `Unresolved ${dynamicHits[0].kind} detected at ${dynamicHits[0].file}:${dynamicHits[0].line} — fail closed from UNREACHABLE to POTENTIALLY_REACHABLE`;
    failClosedReasons.push(reason);
    enhancers.push({ tool: 'layer3-dynamic-sink-guard', detail: reason });
  }

  // Layer 4: Native bytecode/AST analyzers + conservative union with external reachability
  if (enableNativeTools) {
    if (ecosystem === 'go-mod') {
      const gv = tryGoVulnCheck(repoDir, finding.cveId, { spawnImpl });
      if (gv) {
        enhancers.push(gv);
        if (gv.reachable) {
          status = 'REACHABLE';
          confidence = 0.98;
        }
      }
    } else if (ecosystem === 'java-maven' || ecosystem === 'java-gradle') {
      const jd = tryJavaJdeps(repoDir, finding, { spawnImpl });
      if (jd) {
        enhancers.push(jd);
        if (jd.packageReferencedInBytecode && status === 'UNREACHABLE' && packageReferenceCount === 0) {
          status = 'POTENTIALLY_REACHABLE';
          confidence = 0.85;
          failClosedReasons.push(jd.detail);
        }
      }
    }
  }

  if (externalReachability) {
    const extStatus = String(externalReachability.status || '').toUpperCase();
    if (extStatus === 'REACHABLE' || externalReachability.reachable === true) {
      status = 'REACHABLE';
      confidence = Math.max(confidence, 0.96);
      enhancers.push({
        tool: externalReachability.source || 'external-analyzer',
        detail: `Conservative union: external analyzer (${externalReachability.source || 'SAST/SCA'}) reported REACHABLE`
      });
    }
  }

  // Layer 5: Runtime empirical telemetry verification (JVM -Xlog:class+load, JVM agent, eBPF, sys.modules)
  const runtimeResult = ingestRuntimeTrace(runtimeTrace, { finding });
  let runtimeConfirmed = false;
  let runtimeVerifiedZeroLoads = false;
  if (runtimeResult) {
    enhancers.push(runtimeResult);
    if (runtimeResult.runtimeLoaded) {
      status = 'REACHABLE';
      confidence = 0.99;
      runtimeConfirmed = true;
      evidence.push({
        file: 'runtime-telemetry',
        line: 0,
        snippet: runtimeResult.detail,
        kind: 'runtime-loaded-class'
      });
    } else if (runtimeResult.runtimeVerifiedZeroLoads && status === 'UNREACHABLE') {
      runtimeVerifiedZeroLoads = true;
      confidence = Math.max(confidence, 0.97);
    }
  }

  // Transitive graph completeness check
  const graphResolved = RESOLVED_GRAPH_SOURCES.has(String(inventory?.resolutionSource || ''));
  const isDirectDep = (inventory?.components || []).some((c) => {
    const key = c.group ? `${c.group}:${c.name}` : c.name;
    return key.toLowerCase() === String(finding?.packageKey || '').toLowerCase() && c.direct !== false;
  });

  // Strict 4-Level Verdict & Fail-Closed VEX / Removal Eligibility Gate
  // Closed-Loop Graph Opportunity #3: honor O(1) Operational Ontology closure (`HighRiskRuntimeWeakness` -> forbids STATIC_ONLY_OPENVEX)
  const ontologyBlockedVex = Boolean(ontologySafety?.forbidsStaticOnlyOpenVex);
  const isHighRiskVex = Boolean(finding?.kev || isDeserializationCve(finding) || ontologyBlockedVex);
  let verdictLevel;
  let vexEligible = false;
  let deadRemovalEligible = false;

  if (status === 'REACHABLE') {
    verdictLevel = 'PROVEN_REACHABLE';
  } else if (status === 'POTENTIALLY_REACHABLE') {
    verdictLevel = 'POTENTIALLY_REACHABLE';
  } else {
    // status === 'UNREACHABLE'
    const deadCandidate = packageReferenceCount === 0 && (baseReachability?.transitiveDependents ?? 0) === 0;
    if (deadCandidate) {
      if (!isDirectDep && !graphResolved) {
        // Transitive/unknown component in an unresolved graph -> fail closed, do NOT delete!
        status = 'POTENTIALLY_REACHABLE';
        verdictLevel = 'POTENTIALLY_REACHABLE';
        failClosedReasons.push(
          `Dependency graph was not fully resolved (${inventory?.resolutionSource || 'static'}); cannot prove 0 transitive dependents for dead removal.`
        );
      } else {
        verdictLevel = 'VERIFIED_UNREACHABLE';
        deadRemovalEligible = true;
      }
    } else {
      // Used package with 0 symbol hits -> Track A OpenVEX candidate
      if (isHighRiskVex && !runtimeVerifiedZeroLoads) {
        // KEV, deserialization, or Ontology HighRiskRuntimeWeakness CVE cannot rely on static analysis alone for OpenVEX!
        verdictLevel = 'STATICALLY_UNREACHABLE_REQUIRES_VERIFICATION';
        vexEligible = false;
        failClosedReasons.push(
          ontologyBlockedVex
            ? `Ontology closure (${ontologySafety.cweId} -> ${ontologySafety.weaknessClass} subClassOf HighRiskRuntimeWeakness) forbids STATIC_ONLY_OPENVEX without Layer-5 runtime zero-load proof${ontologySafety.d3fendCountermeasure ? ` (MITRE D3FEND: ${ontologySafety.d3fendCountermeasure})` : ''}.`
            : 'High-risk KEV/deserialization CVE on an imported library requires runtime telemetry proof (JVM agent/eBPF/-Xlog:class+load) or safe Track C upgrade before accepting OpenVEX not_affected.'
        );
      } else {
        verdictLevel = 'VERIFIED_UNREACHABLE';
        vexEligible = true;
      }
    }
  }

  const proofSummary =
    baseReachability?.bomRole
      ? `Maven ${baseReachability.bomRole} (${baseReachability.parentOwnership || 'OSS'}) governs inherited dependencies/plugins — fail-closed reachable (confidence ${Math.round(confidence * 100)}%).`
      : verdictLevel === 'PROVEN_REACHABLE'
        ? `Proven reachable (${runtimeConfirmed ? 'runtime-confirmed' : `${symbolMatchCount} vulnerable symbol hit(s)`}; confidence ${Math.round(confidence * 100)}%).`
        : verdictLevel === 'VERIFIED_UNREACHABLE'
          ? `Verified unreachable across source, non-code configs/templates, cross-file call graph, and dynamic/framework guards${runtimeVerifiedZeroLoads ? ' + runtime telemetry (0 loads)' : ''} (confidence ${Math.round(confidence * 100)}%).`
          : verdictLevel === 'STATICALLY_UNREACHABLE_REQUIRES_VERIFICATION'
            ? `Statically unreachable, but gated fail-closed: ${failClosedReasons[0]}`
            : `Fail-closed POTENTIALLY_REACHABLE: ${failClosedReasons[0] || 'conservative fallback — upgrade preferred over OpenVEX'}.`;

  return {
    ...baseReachability,
    status,
    verdictLevel,
    confidence,
    packageReferenceCount,
    symbolMatchCount,
    vexEligible,
    deadRemovalEligible,
    graphResolved,
    runtimeConfirmed,
    runtimeVerifiedZeroLoads,
    autoConfigGuard,
    crossFileTraversalBounds,
    failClosedReasons,
    proofSummary,
    enhancers,
    evidence
  };
}
