import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { getStateDir, normalizeRelPath } from './state-machine.mjs';
import { getEcosystemProfile } from './adapter-loader.mjs';
import { resolveGraphBounds } from './graph-bounds.mjs';
import { stripCommentsByStyle } from './generic-adapter.mjs';

const IGNORE_DIRS = new Set([
  '.git',
  '.opencode',
  'node_modules',
  'target',
  'build',
  'dist',
  'bin',
  'obj',
  '__pycache__',
  '.venv',
  'venv',
  '.foss-remediator',
  '.superpowers',
  'remediation-reference'
]);

const CODE_EXTS = new Set([
  '.java', '.kt', '.scala', '.groovy',
  '.js', '.jsx', '.mjs', '.cjs', '.ts', '.tsx',
  '.py', '.cs', '.fs', '.go', '.rs', '.rb', '.php', '.swift', '.ex', '.exs'
]);
const CONFIG_EXTS = new Set(['.xml', '.yml', '.yaml', '.properties', '.json', '.toml', '.csproj', '.gradle', '.kts', '.mod']);

const SKIP_LARGE_FILENAMES = new Set([
  'package-lock.json',
  'npm-shrinkwrap.json',
  'yarn.lock',
  'pnpm-lock.yaml',
  'cargo.lock',
  'poetry.lock',
  'composer.lock',
  'gemfile.lock',
  'bom.json',
  'cyclonedx.json',
  'sbom.json'
]);

function walkFiles(rootDir, currentDir = rootDir, acc = [], extraIgnore = new Set(), extraExts = new Set(), manifestNames = new Set()) {
  for (const entry of fs.readdirSync(currentDir, { withFileTypes: true })) {
    if (IGNORE_DIRS.has(entry.name) || extraIgnore.has(entry.name)) continue;
    const full = path.join(currentDir, entry.name);
    if (entry.isDirectory()) {
      walkFiles(rootDir, full, acc, extraIgnore, extraExts, manifestNames);
    } else if (entry.isFile()) {
      const lowerName = entry.name.toLowerCase();
      if (SKIP_LARGE_FILENAMES.has(lowerName) || lowerName.endsWith('.min.js') || lowerName.endsWith('.map')) continue;
      const ext = path.extname(entry.name).toLowerCase();
      if (
        CODE_EXTS.has(ext) ||
        CONFIG_EXTS.has(ext) ||
        extraExts.has(ext) ||
        entry.name === 'requirements.txt' ||
        entry.name === 'Gemfile' ||
        entry.name === 'go.mod' ||
        manifestNames.has(entry.name)
      ) {
        let st;
        try {
          st = fs.statSync(full);
        } catch {
          continue;
        }
        if (st.size > 512 * 1024) continue;
        acc.push({ full, rel: normalizeRelPath(path.relative(rootDir, full)), ext, mtimeMs: st.mtimeMs, size: st.size });
      }
    }
  }
  return acc;
}

function classifyRole(relPath, content, profile = null) {
  const lower = relPath.toLowerCase();
  if (profile?.testPatterns?.some((p) => new RegExp(p, 'i').test(relPath))) {
    return 'test';
  }
  if (
    /(^|\/)(test|tests|__tests__|spec|specs)\//i.test(lower) ||
    /(_test|_spec|test|spec)\.(java|kt|ts|tsx|js|jsx|mjs|py|cs|go|rs|rb|php)$/i.test(lower)
  ) {
    return 'test';
  }
  if (
    /^(pom\.xml|build\.gradle(\.kts)?|package\.json|requirements.*\.txt|pyproject\.toml|go\.mod|cargo\.toml|gemfile|composer\.json|.*\.csproj)$/i.test(
      path.basename(lower)
    ) ||
    profile?.manifests?.includes(path.basename(relPath))
  ) {
    return 'manifest';
  }
  if (
    profile?.controllerPatterns?.some((p) => new RegExp(p, 'i').test(relPath) || new RegExp(p, 'i').test(content)) ||
    /(controller|resource|route|routes|handler|endpoint|pages\/|app\.(jsx|tsx|py|rb)$)/i.test(lower) ||
    /@RestController|@Controller|@app\.(get|post|route)|\[ApiController\]|<Route\s+path=|http\.HandleFunc|Route::(get|post)/i.test(content)
  ) {
    return 'controller';
  }
  if (/(service|client|manager|helper|util|components\/|hooks\/)/i.test(lower) || /@Service/.test(content)) {
    return 'service';
  }
  if (/(repository|repo|dao|store)/i.test(lower) || /@Repository|JpaRepository/.test(content)) {
    return 'repository';
  }
  if (/(model|entity|dto|domain)/i.test(lower) || /@Entity/.test(content)) {
    return 'model';
  }
  if (CONFIG_EXTS.has(path.extname(lower))) {
    return 'config';
  }
  return 'other';
}

function extractImports(content, ext, profile = null) {
  const imports = new Set();
  if (ext === '.java' || ext === '.kt') {
    for (const m of content.matchAll(/^\s*import\s+(?:static\s+)?([a-zA-Z0-9_.*]+)\s*;?/gm)) {
      imports.add(m[1]);
    }
  } else if (ext === '.js' || ext === '.jsx' || ext === '.mjs' || ext === '.cjs' || ext === '.ts' || ext === '.tsx') {
    for (const m of content.matchAll(/(?:import\s+[^'"]*from\s+|require\s*\(\s*)['"]([^'"]+)['"]/g)) {
      imports.add(m[1]);
    }
  } else if (ext === '.py') {
    for (const m of content.matchAll(/^\s*(?:from\s+([a-zA-Z0-9_.]+)\s+import|import\s+([a-zA-Z0-9_.]+))/gm)) {
      imports.add(m[1] || m[2]);
    }
  } else if (ext === '.cs') {
    for (const m of content.matchAll(/^\s*using\s+([a-zA-Z0-9_.]+)\s*;/gm)) {
      imports.add(m[1]);
    }
  } else if (profile?.importRegexes?.length) {
    for (const pat of profile.importRegexes) {
      for (const m of content.matchAll(new RegExp(pat, 'gm'))) {
        const val = m[1] || m[2];
        if (val) imports.add(val);
      }
    }
  }
  return Array.from(imports);
}

function extractSymbols(lines, ext, profile = null) {
  const symbols = [];
  const profileRes = (profile?.symbolRegexes || []).map((p) => new RegExp(p));
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (ext === '.java' || ext === '.cs' || ext === '.kt') {
      const cls = line.match(/\b(?:class|interface|record|enum|object)\s+([A-Za-z0-9_]+)/);
      if (cls) symbols.push({ kind: 'type', name: cls[1], line: i + 1 });
      const meth = line.match(/\b(?:public|protected|private)\s+(?:static\s+)?[A-Za-z0-9_<>,\[\]\s]+\s+([a-z][A-Za-z0-9_]*)\s*\(/);
      if (meth && !['if', 'for', 'while', 'switch', 'catch', 'return'].includes(meth[1])) {
        symbols.push({ kind: 'method', name: meth[1], line: i + 1 });
      }
    } else if (ext === '.js' || ext === '.jsx' || ext === '.mjs' || ext === '.ts' || ext === '.tsx') {
      const fn = line.match(/\b(?:export\s+(?:default\s+)?)?(?:async\s+)?(?:function|class)\s+([A-Za-z0-9_]+)/);
      if (fn) symbols.push({ kind: 'symbol', name: fn[1], line: i + 1 });
    } else if (ext === '.py') {
      const py = line.match(/^\s*(?:async\s+)?(?:def|class)\s+([A-Za-z0-9_]+)/);
      if (py) symbols.push({ kind: 'symbol', name: py[1], line: i + 1 });
    } else if (profileRes.length > 0) {
      for (const re of profileRes) {
        const m = line.match(re);
        if (m?.[1]) {
          symbols.push({ kind: 'symbol', name: m[1], line: i + 1 });
          break;
        }
      }
    }
  }
  return symbols;
}

function extractEndpoints(content, ext, profile = null) {
  const endpoints = [];
  if (ext === '.java' || ext === '.kt') {
    const classPrefixMatch = content.match(/@RequestMapping\s*\(\s*(?:value\s*=\s*)?["']([^"']+)["']/);
    const prefix = classPrefixMatch ? classPrefixMatch[1].replace(/\/$/, '') : '';
    const mapRe = /@(Get|Post|Put|Delete|Patch|Request)Mapping\s*\(([^)]*)\)/g;
    for (const m of content.matchAll(mapRe)) {
      const verb = m[1] === 'Request' ? 'ANY' : m[1].toUpperCase();
      const pathMatch = m[2].match(/["']([^"']+)["']/);
      const sub = pathMatch ? pathMatch[1] : '';
      if (m[1] === 'Request' && prefix && sub === prefix) continue;
      endpoints.push(`${verb} ${prefix}${sub.startsWith('/') || !sub ? sub : '/' + sub}`);
    }
  } else if (ext === '.js' || ext === '.jsx' || ext === '.mjs' || ext === '.ts' || ext === '.tsx') {
    for (const m of content.matchAll(/\b(?:app|router)\.(get|post|put|delete|patch)\s*\(\s*['"]([^'"]+)['"]/gi)) {
      endpoints.push(`${m[1].toUpperCase()} ${m[2]}`);
    }
    for (const m of content.matchAll(/<Route\s+[^>]*path\s*=\s*['"]([^'"]+)['"]/gi)) {
      endpoints.push(`UI ${m[1]}`);
    }
    if (/(^|\/)App\.(jsx|tsx)$/.test(content) === false && /export\s+default\s+function\s+App\b/.test(content)) {
      endpoints.push('UI / (App Root)');
    }
  } else if (ext === '.py') {
    for (const m of content.matchAll(/@(?:app|bp|blueprint|router)\.(get|post|put|delete|patch|route)\s*\(\s*['"]([^'"]+)['"]([^)]*)\)/gi)) {
      const verb = m[1].toLowerCase() === 'route'
        ? (m[3]?.match(/methods\s*=\s*\[\s*['"]([A-Z]+)['"]/i)?.[1]?.toUpperCase() || 'GET')
        : m[1].toUpperCase();
      endpoints.push(`${verb} ${m[2]}`);
    }
  } else if (ext === '.cs') {
    for (const m of content.matchAll(/\[Http(Get|Post|Put|Delete)\s*(?:\(\s*"([^"]*)"\s*\))?\]/g)) {
      endpoints.push(`${m[1].toUpperCase()} ${m[2] || '/'}`);
    }
  } else if (profile?.endpointRegexes?.length) {
    for (const pat of profile.endpointRegexes) {
      for (const m of content.matchAll(new RegExp(pat, 'gm'))) {
        if (m[2]) endpoints.push(`${String(m[1]).toUpperCase()} ${m[2]}`);
        else if (m[1]) endpoints.push(`ROUTE ${m[1]}`);
      }
    }
  }
  return Array.from(new Set(endpoints));
}

export function estimateTokens(text) {
  return Math.ceil(String(text || '').length / 4);
}

/**
 * Builds and caches a compact structural source map (.foss-remediator/repo-map.json)
 * outside the LLM so agents query bounded dependency slices instead of whole repositories.
 */
export function buildRepoMap(repoDir, { ecosystem = 'unknown', profile = null } = {}) {
  const absRoot = path.resolve(repoDir);
  const activeProfile = profile || getEcosystemProfile(ecosystem, absRoot);
  const mapPath = path.join(getStateDir(absRoot), 'repo-map.json');
  const prevCache = fs.existsSync(mapPath) ? JSON.parse(fs.readFileSync(mapPath, 'utf8')) : null;
  const prevByPath = new Map((prevCache?.files || []).map((f) => [f.path, f]));

  const extraIgnore = new Set(activeProfile?.ignoreDirs || []);
  const extraExts = new Set((activeProfile?.extensions || []).map((e) => e.toLowerCase()));
  const manifestNames = new Set((activeProfile?.manifests || []).filter((m) => !m.includes('*')));
  if (fs.existsSync(path.join(absRoot, '.opencode', 'plugins', 'foss-guardrail.ts')) && !fs.existsSync(path.join(absRoot, 'harness', 'run-java-demo.mjs'))) {
    extraIgnore.add('harness');
    extraIgnore.add('adapters');
  } else if (ecosystem !== 'node-npm' && fs.existsSync(path.join(absRoot, '.opencode', 'plugins', 'foss-guardrail.ts'))) {
    extraIgnore.add('harness');
    extraIgnore.add('adapters');
  }
  const indexBounds = resolveGraphBounds('code-index');
  const rawWalked = walkFiles(absRoot, absRoot, [], extraIgnore, extraExts, manifestNames);
  const walked = rawWalked.length > indexBounds.maxFiles ? rawWalked.slice(0, indexBounds.maxFiles) : rawWalked;
  const files = [];
  const rawContents = new Map();
  let anyChanged = !prevCache || (prevCache.files || []).length !== walked.length;

  for (const item of walked) {
    const cached = prevByPath.get(item.rel);
    // Stat-first fast-path: if mtimeMs & size match cache, skip readFileSync & SHA-256 completely!
    if (cached && cached.mtimeMs != null && cached.size != null && Math.abs(cached.mtimeMs - item.mtimeMs) < 1 && cached.size === item.size) {
      files.push(cached);
      continue;
    }
    const raw = fs.readFileSync(item.full, 'utf8');
    const hash = crypto.createHash('sha256').update(raw).digest('hex');
    rawContents.set(item.rel, raw);
    if (cached && cached.sha256 === hash) {
      files.push({ ...cached, mtimeMs: item.mtimeMs, size: item.size });
      continue;
    }

    anyChanged = true;
    const lines = raw.split(/\r?\n/);
    const role = classifyRole(item.rel, raw, activeProfile);
    const imports = extractImports(raw, item.ext, activeProfile);
    const symbols = extractSymbols(lines, item.ext, activeProfile);
    const httpEndpoints = extractEndpoints(raw, item.ext, activeProfile);
    const primaryType = symbols.find((s) => s.kind === 'type')?.name || path.basename(item.rel, item.ext);

    files.push({
      path: item.rel,
      ext: item.ext,
      role,
      sha256: hash,
      mtimeMs: item.mtimeMs,
      size: item.size,
      lineCount: lines.length,
      primaryType,
      imports,
      symbols,
      httpEndpoints,
      inboundRefs: [],
      outboundRefs: [],
      centralityScore: 0
    });
  }

  // Fast-path SHA-256 short-circuit: 0 files added/removed/modified -> reuse cached graph & centrality directly
  if (!anyChanged && prevCache && prevCache.ecosystem === ecosystem) {
    return prevCache;
  }

  // Reset edge arrays before linear O(N * T) graph construction
  for (const f of files) {
    f.inboundRefs = [];
    f.outboundRefs = [];
  }

  // Build internal reference graph in linear O(N * avgTokens) time using inverted token index
  // (replaces O(N^2) nested regex scans and redundant disk re-reads)
  const typeToFiles = new Map();
  const nonIdentTypes = [];
  for (const f of files) {
    if (!f.primaryType || f.primaryType.length < 3) continue;
    if (/^[A-Za-z_][A-Za-z0-9_]{2,}$/.test(f.primaryType)) {
      if (!typeToFiles.has(f.primaryType)) typeToFiles.set(f.primaryType, []);
      typeToFiles.get(f.primaryType).push(f);
    } else {
      nonIdentTypes.push(f);
    }
  }

  for (const src of files) {
    const fullContent = rawContents.get(src.path) ?? fs.readFileSync(path.join(absRoot, src.path), 'utf8');
    const tokenSet = new Set(fullContent.match(/\b[A-Za-z_][A-Za-z0-9_]{2,}\b/g) || []);
    for (const imp of src.imports || []) {
      for (const part of String(imp).match(/[A-Za-z_][A-Za-z0-9_]{2,}/g) || []) {
        tokenSet.add(part);
      }
    }

    const matchedDstPaths = new Set();
    for (const tok of tokenSet) {
      if (src.outboundRefs.length >= indexBounds.maxRefsPerFile) break;
      const targets = typeToFiles.get(tok);
      if (!targets) continue;
      for (const dst of targets) {
        if (src.outboundRefs.length >= indexBounds.maxRefsPerFile) break;
        if (dst.path !== src.path && !matchedDstPaths.has(dst.path)) {
          matchedDstPaths.add(dst.path);
          src.outboundRefs.push(dst.path);
          if (dst.inboundRefs.length < indexBounds.maxRefsPerFile) {
            dst.inboundRefs.push(src.path);
          }
        }
      }
    }

    for (const dst of nonIdentTypes) {
      if (src.outboundRefs.length >= indexBounds.maxRefsPerFile) break;
      if (dst.path === src.path || matchedDstPaths.has(dst.path)) continue;
      if ((src.imports || []).some((imp) => imp.endsWith(`.${dst.primaryType}`) || imp.includes(dst.primaryType))) {
        matchedDstPaths.add(dst.path);
        src.outboundRefs.push(dst.path);
        if (dst.inboundRefs.length < indexBounds.maxRefsPerFile) {
          dst.inboundRefs.push(src.path);
        }
      }
    }
  }

  // Score centrality in O(N) using Map lookup: inbound references + endpoint proximity weight
  const byPath = new Map(files.map((f) => [f.path, f]));
  for (const f of files) {
    const endpointBoost = f.httpEndpoints.length > 0 ? 3 : 0;
    const calledByController = f.inboundRefs.some((r) => byPath.get(r)?.role === 'controller') ? 2 : 0;
    f.centralityScore = f.inboundRefs.length * 2 + f.outboundRefs.length * 0.5 + endpointBoost + calledByController;
  }

  const repoMap = {
    schemaVersion: '1.0.0',
    generatedAt: new Date().toISOString(),
    repoDir: absRoot,
    ecosystem,
    summary: {
      totalFiles: files.length,
      controllers: files.filter((f) => f.role === 'controller').length,
      services: files.filter((f) => f.role === 'service').length,
      tests: files.filter((f) => f.role === 'test').length,
      endpoints: files.flatMap((f) => f.httpEndpoints)
    },
    files
  };

  fs.mkdirSync(path.dirname(mapPath), { recursive: true });
  fs.writeFileSync(mapPath, JSON.stringify(repoMap) + '\n', 'utf8');
  // Attach already-read file contents as non-enumerable property so createRepoScanContext starts pre-warmed (0 double disk reads!)
  Object.defineProperty(repoMap, '_rawContents', { value: rawContents, enumerable: false, configurable: true });
  return repoMap;
}

/**
 * Non-blocking wrapper around `buildRepoMap()` that yields to the event loop before and after
 * indexing and lets callers clear cached raw source buffers promptly once scanning completes.
 */
export async function buildRepoMapAsync(repoDir, opts = {}) {
  await new Promise((resolve) => setImmediate(resolve));
  const map = buildRepoMap(repoDir, opts);
  await new Promise((resolve) => setImmediate(resolve));
  return map;
}

export function clearRepoMapRawContents(repoMap) {
  if (repoMap && repoMap._rawContents instanceof Map) {
    repoMap._rawContents.clear();
  }
}

/**
 * Queries a compact, centrality-ranked dependency slice strictly bounded by maxTokens.
 */
function stripCommentsPreservingLines(source, ext) {
  if (['.py', '.rb', '.ex', '.exs'].includes(ext)) return stripCommentsByStyle(source, 'hash');
  if (['.xml', '.csproj'].includes(ext)) return stripCommentsByStyle(source, 'xml');
  return stripCommentsByStyle(source, 'c-style');
}

/**
 * Creates a single-pass, lazily-memoized per-repository scan context reused across all K CVEs
 * in a repo so source files, stripped lines, non-code assets, and dynamic sinks are read once
 * instead of K separate times.
 */
export function createRepoScanContext(repoDir, repoMap = null) {
  const absRoot = path.resolve(repoDir || repoMap?.repoDir || '.');
  const rawTextCache = repoMap?._rawContents instanceof Map ? new Map(repoMap._rawContents) : new Map();
  const linesCache = new Map();
  const strippedLinesCache = new Map();
  const extras = new Map();

  return {
    repoDir: absRoot,
    repoMap,
    stats: { diskReads: 0, cacheHits: 0 },
    getText(relPath) {
      const key = normalizeRelPath(relPath);
      if (rawTextCache.has(key)) {
        this.stats.cacheHits += 1;
        return rawTextCache.get(key);
      }
      const abs = path.isAbsolute(relPath) ? relPath : path.join(absRoot, key);
      if (!fs.existsSync(abs)) {
        rawTextCache.set(key, null);
        return null;
      }
      const text = fs.readFileSync(abs, 'utf8');
      this.stats.diskReads += 1;
      rawTextCache.set(key, text);
      return text;
    },
    getLines(relPath) {
      const key = normalizeRelPath(relPath);
      if (linesCache.has(key)) return linesCache.get(key);
      const text = this.getText(key);
      if (text == null) return null;
      const lines = text.split(/\r?\n/);
      linesCache.set(key, lines);
      return lines;
    },
    getStrippedLines(relPath, ext) {
      const key = `${normalizeRelPath(relPath)}::${ext || ''}`;
      if (strippedLinesCache.has(key)) return strippedLinesCache.get(key);
      const text = this.getText(relPath);
      if (text == null) return null;
      const stripped = stripCommentsPreservingLines(text, ext).split(/\r?\n/);
      strippedLinesCache.set(key, stripped);
      return stripped;
    },
    getOrCompute(slotKey, computeFn) {
      if (extras.has(slotKey)) {
        this.stats.cacheHits += 1;
        return extras.get(slotKey);
      }
      const val = computeFn();
      extras.set(slotKey, val);
      return val;
    },
    /**
     * Precomputed O(1) lookup from file stem -> non-test importing file paths, replacing O(F^2)
     * nested cross-file propagation loops across large repositories.
     */
    getStemToImporters() {
      return this.getOrCompute('__stemToImporters__', () => {
        const index = new Map();
        const mapFiles = repoMap?.files || [];
        const stems = new Set(
          mapFiles.map((f) => path.basename(f.path, path.extname(f.path))).filter((s) => s && s.length >= 2)
        );
        for (const f of mapFiles) {
          if (String(f.role || '').toLowerCase() === 'test') continue;
          const imps = f.imports || [];
          if (imps.length === 0) continue;
          // Extract trailing path/package tokens plus exact segments from each import statement
          const matchedStems = new Set();
          for (const imp of imps) {
            const raw = String(imp || '');
            for (const tok of raw.split(/[^A-Za-z0-9_$-]+/)) {
              if (tok && stems.has(tok)) matchedStems.add(tok);
            }
          }
          for (const st of matchedStems) {
            let bucket = index.get(st);
            if (!bucket) {
              bucket = [];
              index.set(st, bucket);
            }
            bucket.push(f.path);
          }
        }
        return index;
      });
    },
    clear() {
      rawTextCache.clear();
      linesCache.clear();
      strippedLinesCache.clear();
      extras.clear();
      if (repoMap && repoMap._rawContents instanceof Map) {
        repoMap._rawContents.clear();
      }
    }
  };
}

/**
 * Expands an anchor line to its complete enclosing function/method block (brace-aware for
 * Java/JS/TS/Go/Rust/C#/PHP, indent-aware for Python/Ruby), bounded by `maxBlockLines`,
 * so LLMs get a complete code unit in 1 turn without follow-up read_file round-trips.
 */
export function expandToEnclosingBlock(lines, anchorLine, ext = '', { snippetRadius = 4, maxBlockLines = 36 } = {}) {
  const total = lines.length;
  const idx = Math.max(0, Math.min(total - 1, (anchorLine || 1) - 1));
  const fallbackStart = Math.max(1, anchorLine - snippetRadius);
  const fallbackEnd = Math.min(total, anchorLine + snippetRadius);

  if (total === 0) return { startLine: 1, endLine: 1, enclosingBlock: false };

  // Python / indent-delimited blocks
  if (ext === '.py') {
    let defIdx = -1;
    let defIndent = 0;
    for (let i = idx; i >= Math.max(0, idx - maxBlockLines); i--) {
      const m = lines[i].match(/^(\s*)(?:async\s+)?(?:def|class)\s+[A-Za-z0-9_]+/);
      if (m) {
        defIdx = i;
        defIndent = m[1].length;
        // Include contiguous decorators directly above def/class
        while (defIdx > 0 && /^\s*@/.test(lines[defIdx - 1])) defIdx--;
        break;
      }
    }
    if (defIdx !== -1) {
      let endIdx = defIdx;
      for (let i = defIdx + 1; i < Math.min(total, defIdx + maxBlockLines); i++) {
        const l = lines[i];
        if (!l.trim()) {
          endIdx = i;
          continue;
        }
        const indent = (l.match(/^(\s*)/)?.[1] || '').length;
        if (i > idx && indent <= defIndent && !/^\s*@/.test(l)) break;
        endIdx = i;
      }
      if (endIdx >= idx) {
        return { startLine: defIdx + 1, endLine: Math.min(total, endIdx + 1), enclosingBlock: true };
      }
    }
    return { startLine: fallbackStart, endLine: fallbackEnd, enclosingBlock: false };
  }

  // Brace-delimited languages (Java, Kotlin, JS/TS, C#, Go, Rust, PHP)
  if (['.java', '.kt', '.js', '.jsx', '.mjs', '.cjs', '.ts', '.tsx', '.cs', '.go', '.rs', '.php'].includes(ext)) {
    let startIdx = -1;
    let balance = 0;
    for (let i = idx; i >= Math.max(0, idx - maxBlockLines); i--) {
      const line = lines[i];
      for (let c = line.length - 1; c >= 0; c--) {
        if (line[c] === '}') balance++;
        else if (line[c] === '{') {
          if (balance === 0) {
            if (/\b(?:function|class|public|private|protected|async|def|func|fn)\b|=>\s*\{|\)\s*(?::[^{]+)?\{/.test(line)) {
              startIdx = i;
              // Include annotations above Java/TS methods
              while (startIdx > 0 && /^\s*@/.test(lines[startIdx - 1])) startIdx--;
              break;
            }
          } else {
            balance--;
          }
        }
      }
      if (startIdx !== -1) break;
    }
    if (startIdx !== -1) {
      let openCount = 0;
      let sawOpen = false;
      let endIdx = Math.min(total - 1, startIdx + maxBlockLines - 1);
      for (let i = startIdx; i < Math.min(total, startIdx + maxBlockLines); i++) {
        const line = lines[i];
        for (const ch of line) {
          if (ch === '{') {
            openCount++;
            sawOpen = true;
          } else if (ch === '}') {
            openCount--;
          }
        }
        if (sawOpen && openCount <= 0 && i >= idx) {
          endIdx = i;
          break;
        }
      }
      if (endIdx >= idx && endIdx - startIdx + 1 <= maxBlockLines) {
        return { startLine: startIdx + 1, endLine: endIdx + 1, enclosingBlock: true };
      }
    }
  }

  return { startLine: fallbackStart, endLine: fallbackEnd, enclosingBlock: false };
}

export function queryDependencySlice(
  repoMap,
  {
    repoDir,
    importPrefixes = [],
    symbolPatterns = [],
    maxTokens = 1500,
    snippetRadius = 4,
    enclosingBlock = true,
    scanContext = null
  }
) {
  if (!repoMap || !Array.isArray(repoMap.files)) {
    return { callSites: [], snippets: [], reachingEndpoints: [], approxTokens: 0 };
  }
  const absRoot = path.resolve(repoDir || repoMap.repoDir || '.');
  const ctx = scanContext || createRepoScanContext(absRoot, repoMap);
  const byPath = new Map(repoMap.files.map((f) => [f.path, f]));
  const compiledSymbols = symbolPatterns.map((p) => new RegExp(p));

  const callSites = [];
  const candidateFiles = repoMap.files
    .filter((f) => f.role !== 'test' && f.role !== 'manifest')
    .sort((a, b) => b.centralityScore - a.centralityScore);

  for (const f of candidateFiles) {
    const importHit =
      importPrefixes.length === 0 ||
      f.imports.some((imp) => importPrefixes.some((p) => imp.startsWith(p) || imp.includes(p)));

    // Fast skip: if importPrefixes is set and neither imports nor raw text mention any prefix, avoid comment-stripping
    const rawContent = ctx.getText(f.path);
    if (rawContent == null) continue;
    if (importPrefixes.length > 0 && !importHit && !importPrefixes.some((p) => rawContent.includes(p))) {
      continue;
    }

    const lines = ctx.getLines(f.path);
    const codeLines = ctx.getStrippedLines(f.path, f.ext);

    const matchedLines = [];
    for (let i = 0; i < codeLines.length; i++) {
      if (compiledSymbols.some((re) => re.test(codeLines[i]))) {
        matchedLines.push({ line: i + 1, text: lines[i].trim() });
      }
    }

    if (importHit || matchedLines.length > 0) {
      if (importPrefixes.length > 0 && !importHit && matchedLines.length === 0) continue;

      callSites.push({
        file: f.path,
        role: f.role,
        centralityScore: f.centralityScore,
        importMatched: importHit,
        matchedLines
      });
    }
  }

  // Trace reaching HTTP endpoints (hard-bounded depth, visited nodes, and endpoint caps!)
  const bfsBounds = resolveGraphBounds('cross-file');
  const reachingEndpoints = [];
  const coveringTests = new Set();
  const seenEndpoint = new Set();
  let endpointBfsTruncated = false;

  for (const site of callSites.slice(0, 50)) {
    if (reachingEndpoints.length >= 32) {
      endpointBfsTruncated = true;
      break;
    }
    const queue = [{ path: site.file, depth: 0 }];
    const visited = new Set([site.file]);
    let head = 0;
    while (head < queue.length) {
      const { path: curPath, depth } = queue[head++];
      const node = byPath.get(curPath);
      if (!node) continue;
      for (const ep of node.httpEndpoints || []) {
        const key = `${node.path}::${ep}`;
        if (!seenEndpoint.has(key)) {
          seenEndpoint.add(key);
          reachingEndpoints.push({ file: node.path, endpoint: ep });
          if (reachingEndpoints.length >= 32) {
            endpointBfsTruncated = true;
            break;
          }
        }
      }
      if (depth >= bfsBounds.maxDepth || reachingEndpoints.length >= 32) continue;
      for (const callerPath of (node.inboundRefs || []).slice(0, bfsBounds.maxBranchesPerNode)) {
        const caller = byPath.get(callerPath);
        if (!caller) continue;
        if (caller.role === 'test') {
          coveringTests.add(caller.path);
        } else if (!visited.has(callerPath)) {
          if (visited.size >= bfsBounds.maxVisitedNodes) {
            endpointBfsTruncated = true;
            break;
          }
          visited.add(callerPath);
          queue.push({ path: callerPath, depth: depth + 1 });
        }
      }
      if (visited.size >= bfsBounds.maxVisitedNodes) break;
    }
  }

  // Also detect tests that hit reaching HTTP endpoints directly (MockMvc / supertest / etc.)
  const endpointPaths = reachingEndpoints
    .map((e) => e.endpoint.split(/\s+/)[1])
    .filter(Boolean);
  if (endpointPaths.length > 0) {
    for (const testFile of repoMap.files.filter((f) => f.role === 'test')) {
      const testBody = ctx.getText(testFile.path);
      if (testBody && endpointPaths.some((ep) => testBody.includes(ep.replace(/\{[^}]+\}/g, '')))) {
        coveringTests.add(testFile.path);
      }
    }
  }

  // Build token-budgeted snippets using enclosing-block slicing when enabled
  const snippets = [];
  let usedTokens = estimateTokens(
    JSON.stringify({ callSites: callSites.map((c) => c.file), reachingEndpoints, coveringTests: [...coveringTests] })
  );
  let truncated = false;

  for (const site of callSites) {
    const lines = ctx.getLines(site.file) || [];
    const node = byPath.get(site.file);
    const anchorLine = site.matchedLines[0]?.line || 1;
    const range = enclosingBlock
      ? expandToEnclosingBlock(lines, anchorLine, node?.ext || path.extname(site.file).toLowerCase(), {
          snippetRadius
        })
      : {
          startLine: Math.max(1, anchorLine - snippetRadius),
          endLine: Math.min(lines.length, anchorLine + snippetRadius),
          enclosingBlock: false
        };
    const start = range.startLine;
    const end = range.endLine;
    const body = lines
      .slice(start - 1, end)
      .map((l, idx) => `L${start + idx}: ${l}`)
      .join('\n');
    const cost = estimateTokens(body) + 20;
    if (usedTokens + cost > maxTokens) {
      truncated = true;
      break;
    }
    usedTokens += cost;
    snippets.push({
      file: site.file,
      startLine: start,
      endLine: end,
      enclosingBlock: range.enclosingBlock,
      body
    });
  }

  return {
    estimatedTokens: usedTokens,
    maxTokens,
    truncated,
    traversalBounds: {
      maxDepth: bfsBounds.maxDepth,
      maxVisitedNodes: bfsBounds.maxVisitedNodes,
      maxBranchesPerNode: bfsBounds.maxBranchesPerNode,
      truncated: endpointBfsTruncated
    },
    callSites,
    reachingEndpoints,
    coveringTests: Array.from(coveringTests),
    snippets
  };
}

export function getCoverageMap(repoMap, targetFiles = []) {
  const byPath = new Map(repoMap.files.map((f) => [f.path, f]));
  const testFiles = repoMap.files.filter((f) => f.role === 'test');
  const testBodies = new Map();
  const getTestBody = (tfPath) => {
    if (testBodies.has(tfPath)) return testBodies.get(tfPath);
    const cached = repoMap?._rawContents?.get?.(tfPath);
    if (typeof cached === 'string') {
      testBodies.set(tfPath, cached);
      return cached;
    }
    const abs = path.join(repoMap.repoDir, tfPath);
    if (!fs.existsSync(abs)) {
      testBodies.set(tfPath, null);
      return null;
    }
    const body = fs.readFileSync(abs, 'utf8');
    testBodies.set(tfPath, body);
    return body;
  };
  const details = [];

  for (const target of targetFiles) {
    const norm = normalizeRelPath(target);
    const node = byPath.get(norm);
    const directTests = new Set();
    if (node) {
      for (const ref of node.inboundRefs || []) {
        const caller = byPath.get(ref);
        if (caller?.role === 'test') directTests.add(caller.path);
      }
      // Check endpoint-level tests for controllers calling this service (reads each test file at most ONCE!)
      const endpoints = [
        ...(node.httpEndpoints || []),
        ...(node.inboundRefs || []).flatMap((r) => byPath.get(r)?.httpEndpoints || [])
      ];
      for (const tf of testFiles) {
        const body = getTestBody(tf.path);
        if (!body) continue;
        if (
          body.includes(node.primaryType) ||
          endpoints.some((ep) => {
            const p = ep.split(/\s+/)[1]?.replace(/\{[^}]+\}/g, '');
            return p && p.length > 2 && body.includes(p);
          })
        ) {
          directTests.add(tf.path);
        }
      }
    }
    details.push({
      file: norm,
      covered: directTests.size > 0,
      tests: Array.from(directTests)
    });
  }

  const coveredFiles = details.filter((d) => d.covered).map((d) => d.file);
  const uncoveredFiles = details.filter((d) => !d.covered).map((d) => d.file);
  const coverageRatio = details.length === 0 ? 1 : Number((coveredFiles.length / details.length).toFixed(2));
  return { coveredFiles, uncoveredFiles, coverageRatio, details };
}
