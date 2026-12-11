import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { getStateDir, normalizeRelPath } from './state-machine.mjs';
import { getEcosystemProfile } from './adapter-loader.mjs';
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

function walkFiles(rootDir, currentDir = rootDir, acc = [], extraIgnore = new Set(), extraExts = new Set(), manifestNames = new Set()) {
  for (const entry of fs.readdirSync(currentDir, { withFileTypes: true })) {
    if (IGNORE_DIRS.has(entry.name) || extraIgnore.has(entry.name)) continue;
    const full = path.join(currentDir, entry.name);
    if (entry.isDirectory()) {
      walkFiles(rootDir, full, acc, extraIgnore, extraExts, manifestNames);
    } else if (entry.isFile()) {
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
        acc.push({ full, rel: normalizeRelPath(path.relative(rootDir, full)), ext });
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
  const walked = walkFiles(absRoot, absRoot, [], extraIgnore, extraExts, manifestNames);
  const files = [];

  for (const item of walked) {
    const raw = fs.readFileSync(item.full, 'utf8');
    const hash = crypto.createHash('sha256').update(raw).digest('hex');
    const cached = prevByPath.get(item.rel);
    if (cached && cached.sha256 === hash) {
      files.push({ ...cached, inboundRefs: [], outboundRefs: [] });
      continue;
    }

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

  // Build internal reference graph (Aider-style dependency centrality ranking)
  const typeToFiles = new Map();
  for (const f of files) {
    if (!typeToFiles.has(f.primaryType)) typeToFiles.set(f.primaryType, []);
    typeToFiles.get(f.primaryType).push(f);
  }

  for (const src of files) {
    const fullContent = fs.readFileSync(path.join(absRoot, src.path), 'utf8');
    for (const dst of files) {
      if (src.path === dst.path || !dst.primaryType || dst.primaryType.length < 3) continue;
      if (
        src.imports.some((imp) => imp.endsWith(`.${dst.primaryType}`) || imp.includes(dst.primaryType)) ||
        new RegExp(`\\b${dst.primaryType}\\b`).test(fullContent)
      ) {
        src.outboundRefs.push(dst.path);
        dst.inboundRefs.push(src.path);
      }
    }
  }

  // Score centrality: inbound references + endpoint proximity weight
  for (const f of files) {
    const endpointBoost = f.httpEndpoints.length > 0 ? 3 : 0;
    const calledByController = f.inboundRefs.some(
      (r) => files.find((x) => x.path === r)?.role === 'controller'
    )
      ? 2
      : 0;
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
  fs.writeFileSync(mapPath, JSON.stringify(repoMap, null, 2) + '\n', 'utf8');
  return repoMap;
}

/**
 * Queries a compact, centrality-ranked dependency slice strictly bounded by maxTokens.
 */
function stripCommentsPreservingLines(source, ext) {
  if (['.py', '.rb', '.ex', '.exs'].includes(ext)) return stripCommentsByStyle(source, 'hash');
  if (['.xml', '.csproj'].includes(ext)) return stripCommentsByStyle(source, 'xml');
  return stripCommentsByStyle(source, 'c-style');
}

export function queryDependencySlice(
  repoMap,
  { repoDir, importPrefixes = [], symbolPatterns = [], maxTokens = 1500, snippetRadius = 4 }
) {
  const absRoot = path.resolve(repoDir || repoMap.repoDir);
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

    const absPath = path.join(absRoot, f.path);
    if (!fs.existsSync(absPath)) continue;
    const rawContent = fs.readFileSync(absPath, 'utf8');
    const lines = rawContent.split(/\r?\n/);
    const codeLines = stripCommentsPreservingLines(rawContent, f.ext).split(/\r?\n/);

    const matchedLines = [];
    for (let i = 0; i < codeLines.length; i++) {
      if (compiledSymbols.some((re) => re.test(codeLines[i]))) {
        matchedLines.push({ line: i + 1, text: lines[i].trim() });
      }
    }

    if (importHit || matchedLines.length > 0) {
      if (importPrefixes.length > 0 && !importHit && matchedLines.length === 0) continue;
      if (importPrefixes.length > 0 && !importHit) {
        // Avoid accidental generic regex matches like .load( in unrelated files
        const rawText = lines.join('\n');
        const mentionsPrefix = importPrefixes.some((p) => rawText.includes(p));
        if (!mentionsPrefix) continue;
      }

      callSites.push({
        file: f.path,
        role: f.role,
        centralityScore: f.centralityScore,
        importMatched: importHit,
        matchedLines
      });
    }
  }

  // Trace reaching HTTP endpoints (file itself or inbound callers up to depth 2)
  const reachingEndpoints = [];
  const coveringTests = new Set();
  const seenEndpoint = new Set();

  for (const site of callSites) {
    const queue = [site.file];
    const visited = new Set([site.file]);
    while (queue.length > 0) {
      const curPath = queue.shift();
      const node = byPath.get(curPath);
      if (!node) continue;
      for (const ep of node.httpEndpoints || []) {
        const key = `${node.path}::${ep}`;
        if (!seenEndpoint.has(key)) {
          seenEndpoint.add(key);
          reachingEndpoints.push({ file: node.path, endpoint: ep });
        }
      }
      for (const callerPath of node.inboundRefs || []) {
        const caller = byPath.get(callerPath);
        if (!caller) continue;
        if (caller.role === 'test') {
          coveringTests.add(caller.path);
        } else if (!visited.has(callerPath)) {
          visited.add(callerPath);
          queue.push(callerPath);
        }
      }
    }
  }

  // Also detect tests that hit reaching HTTP endpoints directly (MockMvc / supertest / etc.)
  const endpointPaths = reachingEndpoints
    .map((e) => e.endpoint.split(/\s+/)[1])
    .filter(Boolean);
  for (const testFile of repoMap.files.filter((f) => f.role === 'test')) {
    const absTest = path.join(absRoot, testFile.path);
    if (!fs.existsSync(absTest)) continue;
    const testBody = fs.readFileSync(absTest, 'utf8');
    if (endpointPaths.some((ep) => testBody.includes(ep.replace(/\{[^}]+\}/g, '')))) {
      coveringTests.add(testFile.path);
    }
  }

  // Build token-budgeted snippets
  const snippets = [];
  let usedTokens = estimateTokens(
    JSON.stringify({ callSites: callSites.map((c) => c.file), reachingEndpoints, coveringTests: [...coveringTests] })
  );
  let truncated = false;

  for (const site of callSites) {
    const absPath = path.join(absRoot, site.file);
    const lines = fs.readFileSync(absPath, 'utf8').split(/\r?\n/);
    const anchorLine = site.matchedLines[0]?.line || 1;
    const start = Math.max(1, anchorLine - snippetRadius);
    const end = Math.min(lines.length, anchorLine + snippetRadius);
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
    snippets.push({ file: site.file, startLine: start, endLine: end, body });
  }

  return {
    estimatedTokens: usedTokens,
    maxTokens,
    truncated,
    callSites,
    reachingEndpoints,
    coveringTests: Array.from(coveringTests),
    snippets
  };
}

export function getCoverageMap(repoMap, targetFiles = []) {
  const byPath = new Map(repoMap.files.map((f) => [f.path, f]));
  const testFiles = repoMap.files.filter((f) => f.role === 'test');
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
      // Check endpoint-level tests for controllers calling this service
      const endpoints = [
        ...(node.httpEndpoints || []),
        ...(node.inboundRefs || []).flatMap((r) => byPath.get(r)?.httpEndpoints || [])
      ];
      for (const tf of testFiles) {
        const abs = path.join(repoMap.repoDir, tf.path);
        if (!fs.existsSync(abs)) continue;
        const body = fs.readFileSync(abs, 'utf8');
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
