import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { isMainThread, Worker } from 'node:worker_threads';
import { getEcosystemProfile } from './adapter-loader.mjs';
import { stripCommentsByStyle } from './generic-adapter.mjs';
import { resolveGraphBounds } from './graph-bounds.mjs';
import { expandToEnclosingBlock, estimateTokens } from './repo-map.mjs';
import { applySotaSqlitePragmas, runSqliteMaintenance } from './sqlite-optimizer.mjs';
import { getStateDir, normalizeRelPath } from './state-machine.mjs';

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

const CONTROL_KEYWORDS = new Set([
  'if', 'else', 'for', 'while', 'switch', 'case', 'catch', 'try', 'finally', 'return', 'throw',
  'new', 'typeof', 'instanceof', 'await', 'yield', 'super', 'this', 'assert', 'print', 'len',
  'str', 'int', 'float', 'bool', 'list', 'dict', 'set', 'tuple', 'range', 'enumerate', 'isinstance',
  'synchronized', 'sizeof', 'delete', 'void', 'def', 'class', 'function', 'async', 'with', 'elif'
]);

function sha256(text) {
  return crypto.createHash('sha256').update(String(text || '')).digest('hex');
}

function stripCommentsPreservingLines(source, ext) {
  if (['.py', '.rb', '.ex', '.exs'].includes(ext)) return stripCommentsByStyle(source, 'hash');
  if (['.xml', '.csproj'].includes(ext)) return stripCommentsByStyle(source, 'xml');
  return stripCommentsByStyle(source, 'c-style');
}

function walkRepoFiles(rootDir, currentDir = rootDir, acc = [], extraIgnore = new Set(), extraExts = new Set()) {
  if (!fs.existsSync(currentDir)) return acc;
  for (const entry of fs.readdirSync(currentDir, { withFileTypes: true })) {
    if (IGNORE_DIRS.has(entry.name) || extraIgnore.has(entry.name)) continue;
    const full = path.join(currentDir, entry.name);
    if (entry.isDirectory()) {
      walkRepoFiles(rootDir, full, acc, extraIgnore, extraExts);
    } else if (entry.isFile()) {
      const ext = path.extname(entry.name).toLowerCase();
      if (CODE_EXTS.has(ext) || CONFIG_EXTS.has(ext) || extraExts.has(ext)) {
        acc.push({ full, rel: normalizeRelPath(path.relative(rootDir, full)), ext });
      }
    }
  }
  return acc;
}

function classifyFileRole(relPath, content, profile = null) {
  const lower = relPath.toLowerCase();
  if (profile?.testPatterns?.some((p) => new RegExp(p, 'i').test(relPath))) return 'test';
  if (
    /(^|\/)(test|tests|__tests__|spec|specs)\//i.test(lower) ||
    /(_test|_spec|test|spec)\.(java|kt|ts|tsx|js|jsx|mjs|py|cs|go|rs|rb|php)$/i.test(lower) ||
    /(^|\/)test_[^/]+\.py$/i.test(lower)
  ) {
    return 'test';
  }
  if (/^(pom\.xml|build\.gradle(\.kts)?|package\.json|requirements.*\.txt|pyproject\.toml|go\.mod|cargo\.toml|gemfile|composer\.json|.*\.csproj)$/i.test(path.basename(lower))) {
    return 'manifest';
  }
  if (
    /(controller|resource|route|routes|handler|endpoint|pages\/|app\.(jsx|tsx|py|rb)$)/i.test(lower) ||
    /@RestController|@Controller|@app\.(get|post|put|delete|patch|route)|\[ApiController\]|<Route\s+path=|http\.HandleFunc|Route::(get|post)/i.test(content)
  ) {
    return 'controller';
  }
  if (/(dto|request|response|model|entity|domain|schema)/i.test(lower) || /@Entity|class\s+\w+(?:Dto|Request|Response|Model)\b|interface\s+\w+(?:Dto|Request|Response)\b|BaseModel/.test(content)) {
    return 'model';
  }
  if (/(repository|repo|dao|store)/i.test(lower) || /@Repository|JpaRepository/.test(content)) return 'repository';
  if (/(service|client|manager|helper|util|parser|adapter|components\/|hooks\/)/i.test(lower) || /@Service|@Component/.test(content)) {
    return 'service';
  }
  if (CONFIG_EXTS.has(path.extname(lower))) return 'config';
  return 'other';
}

/**
 * Splits a comma-separated argument or parameter string while respecting nested (), {}, [], <>, and string literals.
 */
export function splitBalancedArgs(rawArgsStr) {
  const s = String(rawArgsStr || '').trim();
  if (!s) return [];
  const out = [];
  let cur = '';
  let depthParen = 0;
  let depthBrace = 0;
  let depthBracket = 0;
  let depthAngle = 0;
  let quote = null;

  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    const prev = i > 0 ? s[i - 1] : '';
    if (quote) {
      cur += ch;
      if (ch === quote && prev !== '\\') quote = null;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') {
      quote = ch;
      cur += ch;
      continue;
    }
    if (ch === '(') depthParen++;
    else if (ch === ')') depthParen = Math.max(0, depthParen - 1);
    else if (ch === '{') depthBrace++;
    else if (ch === '}') depthBrace = Math.max(0, depthBrace - 1);
    else if (ch === '[') depthBracket++;
    else if (ch === ']') depthBracket = Math.max(0, depthBracket - 1);
    else if (ch === '<') depthAngle++;
    else if (ch === '>' && prev !== '=') depthAngle = Math.max(0, depthAngle - 1);

    if (ch === ',' && depthParen === 0 && depthBrace === 0 && depthBracket === 0 && depthAngle === 0) {
      if (cur.trim()) out.push(cur.trim());
      cur = '';
    } else {
      cur += ch;
    }
  }
  if (cur.trim()) out.push(cur.trim());
  return out;
}

/**
 * Extracts a balanced parenthesized substring starting at the '(' at index `openIdx`.
 */
function extractBalancedParens(text, openIdx, maxChars = 600) {
  if (text[openIdx] !== '(') return null;
  let depth = 0;
  let quote = null;
  const limit = Math.min(text.length, openIdx + maxChars);
  for (let i = openIdx; i < limit; i++) {
    const ch = text[i];
    const prev = i > 0 ? text[i - 1] : '';
    if (quote) {
      if (ch === quote && prev !== '\\') quote = null;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') {
      quote = ch;
      continue;
    }
    if (ch === '(') depth++;
    else if (ch === ')') {
      depth--;
      if (depth === 0) {
        return {
          inner: text.slice(openIdx + 1, i),
          full: text.slice(openIdx, i + 1),
          closeIdx: i
        };
      }
    }
  }
  return null;
}

function classifyArgumentExpr(expr, enclosingParamNames = new Set()) {
  const trimmed = String(expr || '').trim();
  const base = { expr: trimmed.slice(0, 180) };

  // Python keyword arg: key=value
  const kwMatch = trimmed.match(/^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([\s\S]+)$/);
  if (kwMatch && !trimmed.startsWith('==') && !kwMatch[2].startsWith('=')) {
    return {
      ...base,
      keywordName: kwMatch[1],
      inferredKind: 'keyword_arg',
      valuePreview: kwMatch[2].trim().slice(0, 100)
    };
  }
  // JS/TS options object literal: { timeout: 5000, headers: ... }
  if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
    const keys = [];
    for (const km of trimmed.matchAll(/(?:^|[{,\s])['"]?([A-Za-z_][A-Za-z0-9_-]*)['"]?\s*:/g)) {
      if (!keys.includes(km[1])) keys.push(km[1]);
    }
    return { ...base, inferredKind: 'options_obj', optionKeys: keys };
  }
  if (/^(['"`])[\s\S]*\1$/.test(trimmed)) {
    return { ...base, inferredKind: 'literal_string', literalVal: trimmed.slice(1, -1).slice(0, 120) };
  }
  if (/^-?\d+(?:\.\d+)?[lLdDfF]?$/.test(trimmed)) {
    return { ...base, inferredKind: 'literal_number', literalVal: trimmed };
  }
  if (/^(?:true|false|True|False|null|None|undefined)$/.test(trimmed)) {
    return { ...base, inferredKind: 'literal_bool_or_null', literalVal: trimmed };
  }
  if (/^new\s+[A-Za-z0-9_.$<>,\s]+\s*\(/.test(trimmed)) {
    return { ...base, inferredKind: 'constructor_call' };
  }
  if (/[A-Za-z_][A-Za-z0-9_]*\s*\(/.test(trimmed)) {
    const rootIdent = trimmed.match(/^([A-Za-z_][A-Za-z0-9_]*)/)?.[1];
    return {
      ...base,
      inferredKind: rootIdent && enclosingParamNames.has(rootIdent) ? 'param_derived_call' : 'call_expr',
      fromParam: rootIdent && enclosingParamNames.has(rootIdent) ? rootIdent : null
    };
  }
  const rootIdent = trimmed.match(/^(?:this\.|self\.)?([A-Za-z_][A-Za-z0-9_]*)/)?.[1];
  if (rootIdent && enclosingParamNames.has(rootIdent)) {
    return { ...base, inferredKind: 'param', fromParam: rootIdent };
  }
  if (/^(?:this\.|self\.)/.test(trimmed)) {
    return { ...base, inferredKind: 'field' };
  }
  return { ...base, inferredKind: 'identifier_or_expr' };
}

function parseParamsList(rawParams, ext) {
  const parts = splitBalancedArgs(rawParams);
  const parsed = [];
  let pos = 0;
  for (const part of parts) {
    const clean = part.trim();
    if (!clean || clean === 'self' || clean === 'cls') continue;
    const annotations = [];
    let rest = clean;
    for (const am of clean.matchAll(/@[A-Za-z0-9_.]+(?:\([^)]*\))?/g)) {
      annotations.push(am[0]);
      rest = rest.replace(am[0], ' ');
    }
    rest = rest.replace(/\bfinal\b/g, ' ').replace(/\s+/g, ' ').trim();

    let paramName = rest;
    let declaredType = null;
    let defaultValue = null;

    const eqIdx = rest.indexOf('=');
    if (eqIdx > 0) {
      defaultValue = rest.slice(eqIdx + 1).trim();
      rest = rest.slice(0, eqIdx).trim();
    }

    if (ext === '.py' || ext === '.ts' || ext === '.tsx' || ext === '.kt' || ext === '.rs') {
      const colIdx = rest.indexOf(':');
      if (colIdx > 0) {
        paramName = rest.slice(0, colIdx).replace(/^\*+/, '').replace(/\?$/, '').trim();
        declaredType = rest.slice(colIdx + 1).trim();
      } else {
        paramName = rest.replace(/^\*+/, '').replace(/^\.\.\./, '').trim();
      }
    } else if (ext === '.java' || ext === '.cs') {
      const m = rest.match(/^(.+?)\s+([A-Za-z_][A-Za-z0-9_]*)$/);
      if (m) {
        declaredType = m[1].trim();
        paramName = m[2].trim();
      }
    } else if (ext === '.go') {
      const m = rest.match(/^([A-Za-z_][A-Za-z0-9_]*)\s+(.+)$/);
      if (m) {
        paramName = m[1].trim();
        declaredType = m[2].trim();
      }
    } else {
      paramName = rest.replace(/^\.\.\./, '').trim();
    }

    parsed.push({
      position: pos++,
      paramName: paramName.slice(0, 80),
      declaredType: declaredType ? declaredType.slice(0, 120) : null,
      defaultValue: defaultValue ? defaultValue.slice(0, 80) : null,
      annotations
    });
  }
  return parsed;
}

function extractDetailedImports(content, ext) {
  const imports = [];
  const lines = content.split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const lineNo = i + 1;

    if (ext === '.java' || ext === '.kt') {
      const m = line.match(/^\s*import\s+(?:static\s+)?([A-Za-z0-9_.*]+)\s*;?/);
      if (m) {
        const raw = m[1];
        const isWildcard = raw.endsWith('.*');
        const parts = raw.replace(/\.\*$/, '').split('.');
        const sym = isWildcard ? null : parts[parts.length - 1];
        const pkgHint = isWildcard ? parts.join('.') : parts.slice(0, Math.max(1, parts.length - 1)).join('.');
        imports.push({ rawImport: raw, packageHint: pkgHint, importedSymbol: sym, localAlias: sym, isWildcard, line: lineNo });
      }
    } else if (['.js', '.jsx', '.mjs', '.cjs', '.ts', '.tsx'].includes(ext)) {
      // Join multi-line ES imports: `import {\n  a,\n  b as c\n} from 'pkg'`
      let esmLine = line;
      if (/^\s*import\b/.test(line) && !/\bfrom\s+['"]/.test(line) && line.includes('{')) {
        let j = i + 1;
        while (j < lines.length && j - i <= 20) {
          esmLine += ' ' + lines[j].trim();
          if (/\bfrom\s+['"][^'"]+['"]/.test(lines[j])) {
            i = j;
            break;
          }
          j += 1;
        }
      }
      // import { a, b as c } from 'pkg' | import Foo from 'pkg' | import * as ns from 'pkg'
      const esm = esmLine.match(/^\s*import\s+([\s\S]+?)\s+from\s+['"]([^'"]+)['"]/);
      if (esm) {
        const spec = esm[1].trim();
        const mod = esm[2].trim();
        const star = spec.match(/\*\s+as\s+([A-Za-z0-9_$]+)/);
        if (star) {
          imports.push({ rawImport: mod, packageHint: mod, importedSymbol: '*', localAlias: star[1], isWildcard: true, line: lineNo });
        }
        const named = spec.match(/\{([^}]+)\}/);
        if (named) {
          for (const item of named[1].split(',')) {
            const p = item.trim();
            if (!p) continue;
            const asM = p.match(/^([A-Za-z0-9_$]+)\s+as\s+([A-Za-z0-9_$]+)$/);
            const sym = asM ? asM[1] : p;
            const alias = asM ? asM[2] : p;
            imports.push({ rawImport: mod, packageHint: mod, importedSymbol: sym, localAlias: alias, isWildcard: false, line: lineNo });
          }
        }
        const defPart = spec.replace(/\{[^}]+\}/, '').replace(/\*\s+as\s+[A-Za-z0-9_$]+/, '').replace(/,/g, '').trim();
        if (defPart && /^[A-Za-z0-9_$]+$/.test(defPart)) {
          imports.push({ rawImport: mod, packageHint: mod, importedSymbol: 'default', localAlias: defPart, isWildcard: false, line: lineNo });
        }
      }
      // const x = require('pkg') | const { a: b } = require('pkg')
      const req = line.match(/(?:const|let|var)\s+(\{[^}]+\}|[A-Za-z0-9_$]+)\s*=\s*require\s*\(\s*['"]([^'"]+)['"]\s*\)/);
      if (req) {
        const lhs = req[1].trim();
        const mod = req[2].trim();
        if (lhs.startsWith('{')) {
          for (const item of lhs.slice(1, -1).split(',')) {
            const p = item.trim();
            if (!p) continue;
            const colM = p.match(/^([A-Za-z0-9_$]+)\s*:\s*([A-Za-z0-9_$]+)$/);
            imports.push({ rawImport: mod, packageHint: mod, importedSymbol: colM ? colM[1] : p, localAlias: colM ? colM[2] : p, isWildcard: false, line: lineNo });
          }
        } else {
          imports.push({ rawImport: mod, packageHint: mod, importedSymbol: 'default', localAlias: lhs, isWildcard: false, line: lineNo });
        }
      }
    } else if (ext === '.py') {
      // Join multi-line Python imports: `from pkg import (\n  a,\n  b as c\n)`
      let pyLine = line;
      if (/^\s*from\s+[A-Za-z0-9_.]+\s+import\s*\(/.test(line) && !line.includes(')')) {
        let j = i + 1;
        while (j < lines.length && j - i <= 20) {
          pyLine += ' ' + lines[j].trim();
          if (lines[j].includes(')')) {
            i = j;
            break;
          }
          j += 1;
        }
      }
      const fromM = pyLine.match(/^\s*from\s+([A-Za-z0-9_.]+)\s+import\s+(.+)$/);
      if (fromM) {
        const mod = fromM[1].trim();
        const listStr = fromM[2].replace(/[()]/g, '').trim();
        for (const item of listStr.split(',')) {
          const p = item.trim();
          if (!p) continue;
          const asM = p.match(/^([A-Za-z0-9_*]+)\s+as\s+([A-Za-z0-9_]+)$/);
          const sym = asM ? asM[1] : p;
          const alias = asM ? asM[2] : p;
          imports.push({ rawImport: mod, packageHint: mod, importedSymbol: sym, localAlias: alias, isWildcard: sym === '*', line: lineNo });
        }
      } else {
        const impM = line.match(/^\s*import\s+(.+)$/);
        if (impM) {
          for (const item of impM[1].split(',')) {
            const p = item.trim();
            if (!p) continue;
            const asM = p.match(/^([A-Za-z0-9_.]+)\s+as\s+([A-Za-z0-9_]+)$/);
            const mod = asM ? asM[1] : p;
            const alias = asM ? asM[2] : mod.split('.').pop();
            imports.push({ rawImport: mod, packageHint: mod, importedSymbol: mod, localAlias: alias, isWildcard: false, line: lineNo });
          }
        }
      }
    } else if (ext === '.cs') {
      const m = line.match(/^\s*using\s+(?:([A-Za-z0-9_]+)\s*=\s*)?([A-Za-z0-9_.]+)\s*;/);
      if (m) {
        imports.push({ rawImport: m[2], packageHint: m[2], importedSymbol: m[2].split('.').pop(), localAlias: m[1] || m[2].split('.').pop(), isWildcard: !m[1], line: lineNo });
      }
    } else if (ext === '.go') {
      const m = line.match(/^\s*(?:([A-Za-z0-9_]+)\s+)?["']([^"']+)["']/);
      if (m && (m[2].includes('/') || m[2].includes('.'))) {
        const mod = m[2];
        const alias = m[1] || mod.split('/').pop();
        imports.push({ rawImport: mod, packageHint: mod, importedSymbol: alias, localAlias: alias, isWildcard: false, line: lineNo });
      }
    } else if (ext === '.rb') {
      const m = line.match(/^\s*require(?:_relative)?\s+['"]([^'"]+)['"]/);
      if (m) {
        const mod = m[1];
        imports.push({ rawImport: mod, packageHint: mod, importedSymbol: mod, localAlias: mod.split('/').pop(), isWildcard: false, line: lineNo });
      }
    } else if (ext === '.php') {
      const m = line.match(/^\s*use\s+([A-Za-z0-9_\\]+)(?:\s+as\s+([A-Za-z0-9_]+))?\s*;/);
      if (m) {
        const raw = m[1];
        const sym = raw.split('\\').pop();
        imports.push({ rawImport: raw, packageHint: raw.replace(/\\/g, '/'), importedSymbol: sym, localAlias: m[2] || sym, isWildcard: false, line: lineNo });
      }
    } else if (ext === '.rs') {
      const m = line.match(/^\s*use\s+([A-Za-z0-9_:]+)(?:::\{([^}]+)\})?;/);
      if (m) {
        const base = m[1];
        if (m[2]) {
          for (const s of m[2].split(',')) {
            const name = s.trim();
            if (name) imports.push({ rawImport: `${base}::${name}`, packageHint: base.split('::')[0], importedSymbol: name, localAlias: name, isWildcard: false, line: lineNo });
          }
        } else {
          const sym = base.split('::').pop();
          imports.push({ rawImport: base, packageHint: base.split('::')[0], importedSymbol: sym, localAlias: sym, isWildcard: false, line: lineNo });
        }
      }
    }
  }
  return imports;
}

function extractSymbolsAndFields(rawContent, strippedLines, relPath, ext, role) {
  const lines = rawContent.split(/\r?\n/);
  const symbols = [];
  const diCollaborators = [];
  const dtoFields = [];

  const pkgMatch =
    ext === '.java' || ext === '.kt'
      ? rawContent.match(/^\s*package\s+([A-Za-z0-9_.]+)\s*;?/m)?.[1] || ''
      : ext === '.cs'
        ? rawContent.match(/^\s*namespace\s+([A-Za-z0-9_.]+)/m)?.[1] || ''
        : relPath.replace(/\.[^.]+$/, '').replace(/\//g, '.');

  const classPrefixMatch =
    ext === '.java' || ext === '.kt'
      ? rawContent.match(/@RequestMapping\s*\(\s*(?:value\s*=\s*)?["']([^"']+)["']/)
      : null;
  const classRoutePrefix = classPrefixMatch ? classPrefixMatch[1].replace(/\/$/, '') : '';

  let activeClassName = path.basename(relPath, ext);
  let activeClassFqcn = pkgMatch ? `${pkgMatch}.${activeClassName}` : activeClassName;

  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i];
    const line = strippedLines[i] || '';
    const lineNo = i + 1;

    // Collect contiguous annotations/decorators immediately above this line
    const collectAnnotations = () => {
      const anns = [];
      for (let j = i - 1; j >= Math.max(0, i - 6); j--) {
        const prev = lines[j].trim();
        if (!prev) continue;
        if (prev.startsWith('@') || /^\[Http(Get|Post|Put|Delete|Patch)|^\[Route|^\[ApiController/.test(prev)) {
          anns.unshift(prev);
        } else {
          break;
        }
      }
      return anns;
    };

    if (ext === '.java' || ext === '.kt' || ext === '.cs') {
      const cls = line.match(/\b(?:public\s+|protected\s+|private\s+|internal\s+)?(?:abstract\s+|final\s+|sealed\s+|data\s+)?(class|interface|record|enum)\s+([A-Za-z0-9_]+)/);
      if (cls) {
        const kind = cls[1] === 'record' || role === 'model' ? 'dto' : cls[1];
        activeClassName = cls[2];
        activeClassFqcn = pkgMatch ? `${pkgMatch}.${activeClassName}` : activeClassName;
        const anns = collectAnnotations();
        const block = expandToEnclosingBlock(lines, lineNo, ext, { maxBlockLines: 60 });
        symbols.push({
          kind,
          name: activeClassName,
          fqcn: activeClassFqcn,
          signature: rawLine.trim().slice(0, 180),
          returnType: null,
          startLine: block.startLine,
          endLine: block.endLine,
          annotations: anns,
          params: [],
          bodyExcerpt: lines.slice(block.startLine - 1, Math.min(lines.length, block.startLine + 35)).join('\n')
        });

        // Java record fields in header: record FeeDto(String currency, BigDecimal amount)
        if (cls[1] === 'record') {
          const openIdx = rawLine.indexOf('(');
          if (openIdx >= 0) {
            const bal = extractBalancedParens(rawLine, openIdx);
            if (bal) {
              for (const p of parseParamsList(bal.inner, ext)) {
                dtoFields.push({ className: activeClassName, fieldType: p.declaredType, fieldName: p.paramName, annotations: p.annotations });
              }
            }
          }
        }
        continue;
      }

      // DI / DTO Fields (e.g. private final RateRepository rateRepository; or @Autowired private Foo foo;)
      const fieldM = line.match(/^\s*(?:private|protected|public)\s+(?:final\s+)?([A-Za-z0-9_<>,.?\[\]]+)\s+([a-zA-Z_][A-Za-z0-9_]*)\s*(?:=|;)/);
      if (fieldM && !line.includes('(')) {
        const anns = collectAnnotations();
        const fType = fieldM[1];
        const fName = fieldM[2];
        if (role === 'model' || /Dto|Request|Response|Entity|Model|Rule/.test(activeClassName)) {
          dtoFields.push({ className: activeClassName, fieldType: fType, fieldName: fName, annotations: anns });
        }
        if (
          anns.some((a) => /@Autowired|@Inject|@Resource/.test(a)) ||
          /(Repository|Client|Gateway|Service|Dao|Template|Producer|Publisher|Store|Cache|Broker)$/i.test(fType)
        ) {
          diCollaborators.push({ className: activeClassName, fieldType: fType, fieldName: fName, annotations: anns, line: lineNo });
        }
      }

      // Constructor (captures constructor-injected DI collaborators too!)
      const ctorRe = new RegExp(`\\b(?:public|protected|private)\\s+${activeClassName}\\s*\\(`);
      if (ctorRe.test(line)) {
        const joined = lines.slice(i, Math.min(lines.length, i + 4)).join(' ');
        const openIdx = joined.indexOf('(');
        const bal = openIdx >= 0 ? extractBalancedParens(joined, openIdx) : null;
        const params = bal ? parseParamsList(bal.inner, ext) : [];
        for (const p of params) {
          if (p.declaredType && /(Repository|Client|Gateway|Service|Dao|Template|Producer|Publisher|Store|Cache|Broker)$/i.test(p.declaredType)) {
            diCollaborators.push({ className: activeClassName, fieldType: p.declaredType, fieldName: p.paramName, annotations: p.annotations, line: lineNo });
          }
        }
        const block = expandToEnclosingBlock(lines, lineNo, ext, { maxBlockLines: 40 });
        symbols.push({
          kind: 'constructor',
          name: '<init>',
          fqcn: `${activeClassFqcn}.<init>`,
          signature: `${activeClassName}(${bal ? bal.inner.trim().slice(0, 140) : ''})`,
          returnType: activeClassName,
          startLine: block.startLine,
          endLine: block.endLine,
          annotations: collectAnnotations(),
          params,
          bodyExcerpt: lines.slice(block.startLine - 1, block.endLine).map((l, idx) => `L${block.startLine + idx}: ${l}`).join('\n')
        });
        continue;
      }

      // Method declaration
      const methM = line.match(/\b(?:public|protected|private)\s+(?:static\s+)?(?:synchronized\s+)?(?:final\s+)?([A-Za-z0-9_<>,.?\[\]\s]+?)\s+([a-zA-Z_][A-Za-z0-9_]*)\s*\(/);
      if (methM && !CONTROL_KEYWORDS.has(methM[2]) && methM[2] !== activeClassName) {
        const returnType = methM[1].trim();
        const methName = methM[2];
        const joined = lines.slice(i, Math.min(lines.length, i + 5)).join(' ');
        const sigStart = joined.indexOf(`${methName}(`);
        const openIdx = sigStart >= 0 ? joined.indexOf('(', sigStart) : joined.indexOf('(');
        const bal = openIdx >= 0 ? extractBalancedParens(joined, openIdx) : null;
        const params = bal ? parseParamsList(bal.inner, ext) : [];
        const anns = collectAnnotations();
        const block = expandToEnclosingBlock(lines, lineNo, ext, { maxBlockLines: 48 });

        let endpoint = null;
        for (const a of anns) {
          const epM = a.match(/@(Get|Post|Put|Delete|Patch|Request)Mapping\s*(?:\(([^)]*)\))?/);
          if (epM) {
            const verb = epM[1] === 'Request' ? 'ANY' : epM[1].toUpperCase();
            const sub = epM[2]?.match(/["']([^"']+)["']/)?.[1] || '';
            endpoint = `${verb} ${classRoutePrefix}${sub.startsWith('/') || !sub ? sub : '/' + sub}`;
          }
          const csEp = a.match(/\[Http(Get|Post|Put|Delete|Patch)\s*(?:\(\s*"([^"]*)"\s*\))?\]/);
          if (csEp) {
            endpoint = `${csEp[1].toUpperCase()} ${csEp[2] || '/'}`;
          }
        }

        const kind = role === 'test' || anns.some((a) => /@Test|@ParameterizedTest|\[Fact\]|\[Theory\]/.test(a))
          ? 'test_case'
          : endpoint
            ? 'endpoint'
            : 'method';

        symbols.push({
          kind,
          name: methName,
          fqcn: `${activeClassFqcn}.${methName}`,
          signature: `${returnType} ${methName}(${bal ? bal.inner.trim().slice(0, 140) : ''})`,
          returnType,
          endpoint,
          startLine: block.startLine,
          endLine: block.endLine,
          annotations: anns,
          params,
          bodyExcerpt: lines.slice(block.startLine - 1, block.endLine).map((l, idx) => `L${block.startLine + idx}: ${l}`).join('\n')
        });
      }
    } else if (['.js', '.jsx', '.mjs', '.cjs', '.ts', '.tsx'].includes(ext)) {
      const cls = line.match(/\b(?:export\s+(?:default\s+)?)?(class|interface)\s+([A-Za-z0-9_]+)/);
      if (cls) {
        activeClassName = cls[2];
        activeClassFqcn = `${pkgMatch}.${activeClassName}`;
        const block = expandToEnclosingBlock(lines, lineNo, ext, { maxBlockLines: 48 });
        symbols.push({
          kind: cls[1] === 'interface' || role === 'model' ? 'dto' : 'class',
          name: activeClassName,
          fqcn: activeClassFqcn,
          signature: rawLine.trim().slice(0, 180),
          returnType: null,
          startLine: block.startLine,
          endLine: block.endLine,
          annotations: [],
          params: [],
          bodyExcerpt: lines.slice(block.startLine - 1, block.endLine).map((l, idx) => `L${block.startLine + idx}: ${l}`).join('\n')
        });
        continue;
      }

      // Express / Fastify route handler: app.post('/api/foo', (req, res) => { ... })
      const routeM = line.match(/\b(?:app|router)\.(get|post|put|delete|patch)\s*\(\s*['"]([^'"]+)['"]/i);
      if (routeM) {
        const ep = `${routeM[1].toUpperCase()} ${routeM[2]}`;
        const block = expandToEnclosingBlock(lines, lineNo, ext, { maxBlockLines: 44 });
        symbols.push({
          kind: 'endpoint',
          name: `${routeM[1].toLowerCase()}_${routeM[2].replace(/[^a-zA-Z0-9]+/g, '_')}`,
          fqcn: `${pkgMatch}.${ep}`,
          signature: rawLine.trim().slice(0, 180),
          returnType: null,
          endpoint: ep,
          startLine: block.startLine,
          endLine: block.endLine,
          annotations: [ep],
          params: [{ position: 0, paramName: 'req', declaredType: 'Request', defaultValue: null, annotations: [] }],
          bodyExcerpt: lines.slice(block.startLine - 1, block.endLine).map((l, idx) => `L${block.startLine + idx}: ${l}`).join('\n')
        });
      }

      // Function / arrow function / test()
      const fnM =
        line.match(/\b(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s+([A-Za-z0-9_$]+)\s*\(/) ||
        line.match(/\b(?:export\s+)?(?:const|let|var)\s+([A-Za-z0-9_$]+)\s*=\s*(?:async\s+)?\(([^)]*)\)\s*(?::[^=]+)?=>/);
      if (fnM && !CONTROL_KEYWORDS.has(fnM[1])) {
        const fnName = fnM[1];
        const openIdx = rawLine.indexOf('(');
        const bal = openIdx >= 0 ? extractBalancedParens(rawLine, openIdx) : null;
        const params = bal ? parseParamsList(bal.inner, ext) : [];
        const block = expandToEnclosingBlock(lines, lineNo, ext, { maxBlockLines: 44 });
        symbols.push({
          kind: role === 'test' ? 'test_case' : 'function',
          name: fnName,
          fqcn: `${pkgMatch}.${fnName}`,
          signature: `${fnName}(${bal ? bal.inner.trim().slice(0, 140) : ''})`,
          returnType: null,
          startLine: block.startLine,
          endLine: block.endLine,
          annotations: [],
          params,
          bodyExcerpt: lines.slice(block.startLine - 1, block.endLine).map((l, idx) => `L${block.startLine + idx}: ${l}`).join('\n')
        });
      }

      // Vitest / Jest / node:test cases
      const testM = role === 'test' && line.match(/\b(?:it|test)\s*\(\s*['"`]([^'"`]+)['"`]/);
      if (testM) {
        const block = expandToEnclosingBlock(lines, lineNo, ext, { maxBlockLines: 36 });
        symbols.push({
          kind: 'test_case',
          name: testM[1].slice(0, 80),
          fqcn: `${pkgMatch}::${testM[1].slice(0, 60)}`,
          signature: rawLine.trim().slice(0, 160),
          returnType: null,
          startLine: block.startLine,
          endLine: block.endLine,
          annotations: [],
          params: [],
          bodyExcerpt: lines.slice(block.startLine - 1, block.endLine).map((l, idx) => `L${block.startLine + idx}: ${l}`).join('\n')
        });
      }
    } else if (ext === '.py') {
      const cls = line.match(/^\s*class\s+([A-Za-z0-9_]+)(?:\(([^)]*)\))?\s*:/);
      if (cls) {
        activeClassName = cls[1];
        activeClassFqcn = `${pkgMatch}.${activeClassName}`;
        const block = expandToEnclosingBlock(lines, lineNo, ext, { maxBlockLines: 48 });
        symbols.push({
          kind: /BaseModel|Schema|Dto|Request|Response/.test(cls[2] || cls[1]) ? 'dto' : 'class',
          name: activeClassName,
          fqcn: activeClassFqcn,
          signature: rawLine.trim().slice(0, 180),
          returnType: null,
          startLine: block.startLine,
          endLine: block.endLine,
          annotations: collectAnnotations(),
          params: [],
          bodyExcerpt: lines.slice(block.startLine - 1, block.endLine).map((l, idx) => `L${block.startLine + idx}: ${l}`).join('\n')
        });
        continue;
      }

      const defM = line.match(/^\s*(?:async\s+)?def\s+([A-Za-z0-9_]+)\s*\(/);
      if (defM) {
        const fnName = defM[1];
        const joined = lines.slice(i, Math.min(lines.length, i + 4)).join(' ');
        const openIdx = joined.indexOf('(');
        const bal = openIdx >= 0 ? extractBalancedParens(joined, openIdx) : null;
        const params = bal ? parseParamsList(bal.inner, ext) : [];
        const retM = joined.match(/\)\s*->\s*([^:]+):/);
        const anns = collectAnnotations();
        let endpoint = null;
        for (const a of anns) {
          const epM = a.match(/@(?:app|bp|blueprint|router)\.(get|post|put|delete|patch|route)\s*\(\s*['"]([^'"]+)['"]([^)]*)\)/i);
          if (epM) {
            const verb = epM[1].toLowerCase() === 'route'
              ? (epM[3]?.match(/methods\s*=\s*\[\s*['"]([A-Z]+)['"]/i)?.[1]?.toUpperCase() || 'GET')
              : epM[1].toUpperCase();
            endpoint = `${verb} ${epM[2]}`;
          }
        }
        const block = expandToEnclosingBlock(lines, lineNo, ext, { maxBlockLines: 44 });
        const kind = role === 'test' || fnName.startsWith('test_') ? 'test_case' : endpoint ? 'endpoint' : 'function';
        symbols.push({
          kind,
          name: fnName,
          fqcn: `${pkgMatch}.${fnName}`,
          signature: `def ${fnName}(${bal ? bal.inner.trim().slice(0, 140) : ''})${retM ? ` -> ${retM[1].trim()}` : ''}`,
          returnType: retM ? retM[1].trim() : null,
          endpoint,
          startLine: block.startLine,
          endLine: block.endLine,
          annotations: anns,
          params,
          bodyExcerpt: lines.slice(block.startLine - 1, block.endLine).map((l, idx) => `L${block.startLine + idx}: ${l}`).join('\n')
        });
      }
    } else if (ext === '.go' || ext === '.rs' || ext === '.rb' || ext === '.php') {
      const m =
        line.match(/^\s*func\s+(?:\([^)]+\)\s+)?([A-Za-z0-9_]+)\s*\(/) ||
        line.match(/^\s*(?:pub\s+)?(?:async\s+)?fn\s+([A-Za-z0-9_]+)\s*\(/) ||
        line.match(/^\s*def\s+([A-Za-z0-9_?!]+)(?:\s*\()?/) ||
        line.match(/\bfunction\s+([A-Za-z0-9_]+)\s*\(/);
      if (m && !CONTROL_KEYWORDS.has(m[1])) {
        const openIdx = rawLine.indexOf('(');
        const bal = openIdx >= 0 ? extractBalancedParens(rawLine, openIdx) : null;
        const params = bal ? parseParamsList(bal.inner, ext) : [];
        const block = expandToEnclosingBlock(lines, lineNo, ext, { maxBlockLines: 40 });
        symbols.push({
          kind: role === 'test' ? 'test_case' : 'function',
          name: m[1],
          fqcn: `${pkgMatch}.${m[1]}`,
          signature: rawLine.trim().slice(0, 160),
          returnType: null,
          startLine: block.startLine,
          endLine: block.endLine,
          annotations: [],
          params,
          bodyExcerpt: lines.slice(block.startLine - 1, block.endLine).map((l, idx) => `L${block.startLine + idx}: ${l}`).join('\n')
        });
      }
    }
  }

  return { pkgMatch, symbols, diCollaborators, dtoFields };
}

/**
 * Extracts how a third-party library call's return value is consumed downstream inside the enclosing
 * method (property/map key dereferences, type casts, null guards, method chains, collection iteration,
 * persistence/state sinks, or direct return / HTTP serialization).
 */
export function extractReturnValueUsage({
  rawLines = [],
  strippedLines = [],
  callLineNo = 1,
  enclosing = null,
  returnBinding = null,
  exactCallText = ''
} = {}) {
  const usageKinds = new Set();
  const accessedKeysOrProps = new Set();
  const expectedTypes = new Set();
  const nullGuards = [];
  const inlineChainedCalls = [];
  const downstreamLines = [];

  const rawCallLine = String(rawLines[callLineNo - 1] || '').trim();
  const returnedDirectly = returnBinding === 'returned_directly' || /^\s*return\b/.test(rawCallLine);
  if (returnedDirectly) {
    usageKinds.add('DIRECT_RETURN_OR_HTTP_RESPONSE');
  }

  // Capture inline chained calls immediately after the target call on the same line (e.g. `createInterpolator().replace(s)` or `axios.get(u).then(...)`)
  if (exactCallText) {
    const idx = rawCallLine.indexOf(exactCallText);
    if (idx >= 0) {
      const tail = rawCallLine.slice(idx + exactCallText.length);
      for (const cm of tail.matchAll(/\.([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]{0,80})\)/g)) {
        inlineChainedCalls.push(`.${cm[1]}(${cm[2].trim()})`);
        usageKinds.add('METHOD_CHAIN_CALL');
        if (cm[1] === 'get' || cm[1] === 'getOrDefault' || cm[1] === 'path' || cm[1] === 'findValue') {
          const keyM = cm[2].match(/['"`]([^'"`]+)['"`]/);
          if (keyM) {
            accessedKeysOrProps.add(keyM[1]);
            usageKinds.add('FIELD_OR_KEY_ACCESS');
          }
        }
      }
      for (const pm of tail.matchAll(/(?:\?\.|\.)([A-Za-z_][A-Za-z0-9_]*)(?!\s*\()/g)) {
        accessedKeysOrProps.add(pm[1]);
        usageKinds.add('FIELD_OR_KEY_ACCESS');
      }
      for (const bm of tail.matchAll(/\[\s*['"`]([^'"`]+)['"`]\s*\]/g)) {
        accessedKeysOrProps.add(bm[1]);
        usageKinds.add('FIELD_OR_KEY_ACCESS');
      }
    }
  }

  // Extract bound identifier(s): Java `Map<String, Object> parsed`, JS `const { data, status }`, Python `resp`
  let bindingVar = null;
  const destructuredVars = [];
  const trackedVars = new Set();
  if (returnBinding && returnBinding !== 'returned_directly') {
    const cleanBind = String(returnBinding).replace(/\b(?:final|const|let|var|val|mut|auto)\b/g, '').trim();
    const destructM = cleanBind.match(/^\{([^}]+)\}$/) || cleanBind.match(/^\[([^\]]+)\]$/);
    if (destructM) {
      for (const part of destructM[1].split(',')) {
        const piece = part.trim();
        if (!piece) continue;
        const colonParts = piece.split(':').map((x) => x.trim());
        const propName = colonParts[0].split('=')[0].trim();
        const localName = (colonParts[1] || colonParts[0]).split('=')[0].trim();
        if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(propName)) {
          destructuredVars.push(propName);
          accessedKeysOrProps.add(propName);
          usageKinds.add('FIELD_OR_KEY_ACCESS');
        }
        if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(localName)) trackedVars.add(localName);
      }
    } else {
      // Check declared type prefix in Java/C#/Kotlin (e.g., `Map<String, Object> cfg` or `BigDecimal rate`)
      const typedDecl = cleanBind.match(/^([A-Z][A-Za-z0-9_.<>,\s?[\]]*?)\s+([A-Za-z_][A-Za-z0-9_]*)$/);
      if (typedDecl) {
        expectedTypes.add(typedDecl[1].trim().slice(0, 60));
        bindingVar = typedDecl[2];
        trackedVars.add(bindingVar);
      } else {
        const simpleId = cleanBind.match(/([A-Za-z_][A-Za-z0-9_]*)$/);
        if (simpleId && !CONTROL_KEYWORDS.has(simpleId[1])) {
          bindingVar = simpleId[1];
          trackedVars.add(bindingVar);
        }
      }
    }
    // Check explicit cast on the call line itself (e.g., `(Map<String, Object>) yaml.load(...)` or `as ResponseDto`)
    const javaCast = rawCallLine.match(/=\s*\(\s*([A-Z][A-Za-z0-9_.<>,\s?[\]]{1,50})\s*\)/);
    if (javaCast) {
      expectedTypes.add(javaCast[1].trim());
      usageKinds.add('TYPE_CAST_OR_COERCION');
    }
    const tsCast = rawCallLine.match(/\bas\s+([A-Z][A-Za-z0-9_.<>,\s[\]]{1,50})/);
    if (tsCast) {
      expectedTypes.add(tsCast[1].trim());
      usageKinds.add('TYPE_CAST_OR_COERCION');
    }
  }

  // Scan downstream statements inside the enclosing method body (tracking 1-hop derived aliases like `Object rawFee = parsed.get("feeRate"); return new BigDecimal(String.valueOf(rawFee));`)
  if (trackedVars.size > 0) {
    const endLine = enclosing ? Math.min(rawLines.length, enclosing.endLine) : Math.min(rawLines.length, callLineNo + 25);
    const buildVarAlts = () =>
      Array.from(trackedVars)
        .map((v) => v.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))
        .join('|');

    for (let ln = callLineNo + 1; ln <= endLine && downstreamLines.length < 10; ln++) {
      const stripped = String(strippedLines[ln - 1] || '');
      const varAlts = buildVarAlts();
      const varRe = new RegExp(`\\b(?:${varAlts})\\b`);
      if (!varRe.test(stripped)) continue;
      const rawLine = String(rawLines[ln - 1] || '').trim();
      const lineKinds = [];

      // Track derived local alias assigned from a tracked return variable (multi-step return consumption!)
      const eqIdx = stripped.indexOf('=');
      if (eqIdx > 0 && stripped[eqIdx + 1] !== '=' && stripped[eqIdx - 1] !== '!' && stripped[eqIdx - 1] !== '<' && stripped[eqIdx - 1] !== '>') {
        const rhs = stripped.slice(eqIdx + 1);
        if (varRe.test(rhs)) {
          const lhsClean = stripped.slice(0, eqIdx).replace(/\b(?:final|const|let|var|val)\b/g, '').trim();
          const lhsId = lhsClean.match(/([a-zA-Z_][a-zA-Z0-9_]*)$/)?.[1];
          if (lhsId && !CONTROL_KEYWORDS.has(lhsId) && trackedVars.size < 8) {
            trackedVars.add(lhsId);
          }
        }
      }

      // 1. Key / property access: v.get("k"), v["k"], v.prop, v?.prop
      for (const gm of stripped.matchAll(new RegExp(`\\b(?:${varAlts})(?:\\?\\.|\\.)(?:get|getOrDefault|opt|path|findValue|prop|attr)\\s*\\(\\s*['"\`]([^'"\`]+)['"\`]`, 'g'))) {
        accessedKeysOrProps.add(gm[1]);
        usageKinds.add('FIELD_OR_KEY_ACCESS');
        lineKinds.push('FIELD_OR_KEY_ACCESS');
      }
      for (const bm of stripped.matchAll(new RegExp(`\\b(?:${varAlts})\\s*\\[\\s*['"\`]([^'"\`]+)['"\`]\\s*\\]`, 'g'))) {
        accessedKeysOrProps.add(bm[1]);
        usageKinds.add('FIELD_OR_KEY_ACCESS');
        lineKinds.push('FIELD_OR_KEY_ACCESS');
      }
      for (const pm of stripped.matchAll(new RegExp(`\\b(?:${varAlts})(?:\\?\\.|\\.)([A-Za-z_][A-Za-z0-9_]*)(?!\\s*\\()`, 'g'))) {
        accessedKeysOrProps.add(pm[1]);
        usageKinds.add('FIELD_OR_KEY_ACCESS');
        lineKinds.push('FIELD_OR_KEY_ACCESS');
      }

      // 2. Method calls on bound return value: v.method(...)
      for (const mm of stripped.matchAll(new RegExp(`\\b(?:${varAlts})(?:\\?\\.|\\.)([A-Za-z_][A-Za-z0-9_]*)\\s*\\(`, 'g'))) {
        if (!['get', 'getOrDefault'].includes(mm[1])) {
          usageKinds.add('METHOD_CHAIN_CALL');
          lineKinds.push(`METHOD_CALL:${mm[1]}`);
        }
        if (/^(?:map|forEach|filter|reduce|stream|iterator|entries|keys|values|items)$/i.test(mm[1])) {
          usageKinds.add('COLLECTION_ITERATION');
        }
      }

      // 3. Explicit type cast or numeric/string coercion
      if (/\b(?:new\s+BigDecimal|BigDecimal\.valueOf|Integer\.parseInt|Long\.parseLong|Double\.parseDouble|Number|parseInt|parseFloat|Decimal|int|float|str|bool)\s*\(/.test(stripped) || /\(\s*[A-Z][A-Za-z0-9_<>]+\s*\)/.test(stripped)) {
        usageKinds.add('TYPE_CAST_OR_COERCION');
        lineKinds.push('TYPE_CAST_OR_COERCION');
        const castHit = stripped.match(/\b(BigDecimal|Integer|Long|Double|Decimal|Number|String|Map|List)\b/);
        if (castHit) expectedTypes.add(castHit[1]);
      }

      // 4. Null / emptiness guards
      if (
        new RegExp(`(?:==|!=|===|!==)\\s*(?:null|undefined|None)|\\b(?:isEmpty|requireNonNull|Optional\\.ofNullable)\\b|\\bif\\s+not\\s+(?:${varAlts})\\b|\\b(?:${varAlts})\\?\\.`).test(stripped)
      ) {
        usageKinds.add('NULL_OR_EMPTY_GUARD');
        lineKinds.push('NULL_OR_EMPTY_GUARD');
        if (nullGuards.length < 4) nullGuards.push(`L${ln}: ${rawLine.slice(0, 120)}`);
      }

      // 5. Collection iteration
      if (new RegExp(`\\bfor\\s*(?:\\([^)]*\\b(?:${varAlts})\\b|[^:]+\\bin\\s+(?:${varAlts})\\b)|\\blen\\s*\\(\\s*(?:${varAlts})\\s*\\)`).test(stripped)) {
        usageKinds.add('COLLECTION_ITERATION');
        lineKinds.push('COLLECTION_ITERATION');
      }

      // 6. State mutation / repository persistence / outbound sink
      if (/\b(?:save|saveAll|persist|insert|update|put|set|publish|send|emit|write|dispatch)\s*\(/.test(stripped)) {
        usageKinds.add('MUTATION_OR_STORE');
        lineKinds.push('MUTATION_OR_STORE');
      }

      // 7. Returned to caller / serialized to HTTP response
      if (/^\s*return\b/.test(stripped) || /\b(?:ResponseEntity|jsonify|res\.json|res\.send|HttpResponse|Ok|JsonResponse)\b/.test(stripped)) {
        usageKinds.add('DIRECT_RETURN_OR_HTTP_RESPONSE');
        lineKinds.push('DIRECT_RETURN_OR_HTTP_RESPONSE');
      }

      downstreamLines.push({
        line: ln,
        usageKinds: Array.from(new Set(lineKinds.length > 0 ? lineKinds : ['REFERENCED'])),
        code: rawLine.slice(0, 180)
      });
    }
  }

  return {
    bindingVar,
    destructuredVars,
    returnedDirectly: returnedDirectly || usageKinds.has('DIRECT_RETURN_OR_HTTP_RESPONSE'),
    inlineChainedCalls: inlineChainedCalls.slice(0, 6),
    usageKinds: Array.from(usageKinds),
    accessedKeysOrProps: Array.from(accessedKeysOrProps).slice(0, 15),
    expectedTypes: Array.from(expectedTypes).slice(0, 8),
    nullGuards,
    downstreamLines
  };
}

/**
 * Extracts exact third-party library method & constructor invocations with:
 * - resolved library class & package hint (handling aliases, wildcard imports, `this.`/`self.` fields & chained calls!)
 * - individual parsed argument expressions + parameter origin tracing
 * - option/flag keys + stable fingerprint hash
 * - return-value binding + downstream return-value usage tracing, caught exceptions, branch guards, and risk flags
 */
function extractLibraryCallSites({ rawContent, strippedLines, imports, symbols, ext }) {
  const rawLines = rawContent.split(/\r?\n/);
  const callSites = [];

  // Map local alias -> import record (plus wildcard imports for Java/Python packages)
  const aliasToImport = new Map();
  const wildcardImports = [];
  for (const imp of imports) {
    if (imp.isWildcard) wildcardImports.push(imp);
    if (imp.localAlias) aliasToImport.set(imp.localAlias, imp);
    if (imp.importedSymbol && imp.importedSymbol !== '*' && imp.importedSymbol !== 'default') {
      if (!aliasToImport.has(imp.importedSymbol)) aliasToImport.set(imp.importedSymbol, imp);
    }
  }
  if (aliasToImport.size === 0 && wildcardImports.length === 0) {
    return callSites;
  }

  // Known class -> wildcard package hint heuristic when a file uses `import pkg.*;`
  const resolveWildcardClass = (clsName) => {
    if (!clsName || wildcardImports.length === 0) return null;
    const lowerCls = clsName.toLowerCase();
    // Prefer a wildcard import whose package path shares a stem with the class (e.g. `Yaml`/`SafeConstructor` -> `org.yaml.snakeyaml`)
    const directHint = wildcardImports.find((w) => {
      const hint = String(w.packageHint || w.rawImport || '').toLowerCase();
      return (
        hint.includes(lowerCls) ||
        (lowerCls.includes('yaml') && hint.includes('yaml')) ||
        (lowerCls.includes('constructor') && hint.includes('snakeyaml')) ||
        (lowerCls.includes('loaderoptions') && hint.includes('snakeyaml')) ||
        (lowerCls.includes('objectmapper') && hint.includes('jackson')) ||
        (lowerCls.includes('json') && hint.includes('jackson')) ||
        (lowerCls.includes('httpclient') && hint.includes('httpclient')) ||
        (lowerCls.includes('substitutor') && hint.includes('commons.text'))
      );
    });
    if (directHint) return directHint;
    // If file has only 1 non-JDK wildcard import, associate unknown capitalized third-party constructor/static class with it
    const nonStdWildcards = wildcardImports.filter((w) => !/^(?:java|javax|kotlin|scala)\./i.test(String(w.rawImport || '')));
    if (nonStdWildcards.length === 1 && !/^(?:String|Object|Integer|Long|Double|Boolean|List|Map|Set|ArrayList|HashMap|HashSet|BigDecimal|Optional|RuntimeException|IllegalArgumentException|Exception|System|Math|Objects|Collections|Arrays|Paths|Files|UUID|Instant|LocalDate)$/.test(clsName)) {
      return nonStdWildcards[0];
    }
    return null;
  };

  // Track variable & `this.`/`self.` field -> imported type bindings inside the file
  const varToImport = new Map();
  for (const line of strippedLines) {
    // Java / C# typed declaration or field: Yaml yaml = ... or private final ObjectMapper mapper;
    const javaDecl = line.match(/\b([A-Z][A-Za-z0-9_]*)(?:<[^>]+>)?\s+([a-zA-Z_][A-Za-z0-9_]*)\s*(?:=|;|,|\))/);
    if (javaDecl) {
      const impHit = aliasToImport.get(javaDecl[1]) || resolveWildcardClass(javaDecl[1]);
      if (impHit) {
        varToImport.set(javaDecl[2], { imp: impHit, typeName: javaDecl[1] });
      }
    }
    // JS/TS / Python assignment from constructor/factory (including `this.client = ...` / `self.session = ...`)
    const assignM = line.match(/(?:const|let|var|this\.|self\.)?\s*([a-zA-Z_][A-Za-z0-9_]*)\s*=\s*(?:new\s+)?([A-Za-z_][A-Za-z0-9_]*)(?:\.([A-Za-z_][A-Za-z0-9_]*))?\s*\(/);
    if (assignM) {
      const impHit = aliasToImport.get(assignM[2]) || resolveWildcardClass(assignM[2]);
      if (impHit) {
        varToImport.set(assignM[1], {
          imp: impHit,
          typeName: assignM[3] ? `${assignM[2]}.${assignM[3]}` : assignM[2]
        });
      }
    }
  }

  // Find enclosing symbol for any 1-based line
  const methodSymbols = symbols.filter((s) => ['method', 'function', 'endpoint', 'constructor', 'test_case'].includes(s.kind));
  const findEnclosing = (lineNo) => {
    let best = null;
    for (const s of methodSymbols) {
      if (lineNo >= s.startLine && lineNo <= s.endLine) {
        if (!best || (s.endLine - s.startLine) < (best.endLine - best.startLine)) best = s;
      }
    }
    return best;
  };

  // Helper to scan surrounding method block for caught exceptions & branch guards
  const extractSurroundingContext = (enclosing, callLine) => {
    const start = enclosing ? enclosing.startLine : Math.max(1, callLine - 8);
    const end = enclosing ? enclosing.endLine : Math.min(rawLines.length, callLine + 12);
    const blockLines = strippedLines.slice(start - 1, end);
    const caught = new Set();
    const branches = [];

    for (const bl of blockLines) {
      // Java / C# / JS catch (ExType e)
      for (const cm of bl.matchAll(/\bcatch\s*\(\s*([A-Za-z0-9_.|\s]+?)(?:\s+[a-zA-Z_][A-Za-z0-9_]*)?\s*\)/g)) {
        for (const t of cm[1].split('|')) {
          const clean = t.trim();
          if (clean && clean !== 'e' && clean !== 'err') caught.add(clean);
        }
      }
      // Python except (ValueError, KeyError) as e:
      for (const pm of bl.matchAll(/\bexcept\s+\(?([A-Za-z0-9_.,\s]+)\)?\s*(?:as\s+\w+)?\s*:/g)) {
        for (const t of pm[1].split(',')) {
          const clean = t.trim();
          if (clean) caught.add(clean);
        }
      }
      // Surrounding if / guard conditions near the call
      const ifM = bl.match(/^\s*(?:if|elif)\s*(?:\(([^)]+)\)|([^:]+):)/);
      if (ifM) {
        const cond = (ifM[1] || ifM[2] || '').trim();
        if (cond && cond.length <= 120 && branches.length < 6) {
          branches.push(cond);
        }
      }
    }
    return { caughtExceptions: Array.from(caught), branchGuards: branches };
  };

  const seenCallKey = new Set();

  for (let i = 0; i < strippedLines.length; i++) {
    const codeLine = strippedLines[i];
    if (!codeLine.trim() || /^\s*(?:import|from|package|using)\b/.test(codeLine)) continue;
    const lineNo = i + 1;
    const enclosing = findEnclosing(lineNo);
    const enclosingParamNames = new Set((enclosing?.params || []).map((p) => p.paramName));
    const joinedWindow = strippedLines.slice(i, Math.min(strippedLines.length, i + 4)).join(' ');

    const recordSite = ({ imp, receiverExpr, receiverType, libraryClass, libraryMethod, bal, matchText }) => {
      const dedupKey = `${lineNo}:${libraryClass}:${libraryMethod}:${receiverExpr || ''}`;
      if (seenCallKey.has(dedupKey)) return;
      seenCallKey.add(dedupKey);

      const rawArgList = bal ? splitBalancedArgs(bal.inner) : [];
      const args = rawArgList.map((a, idx) => ({ pos: idx, ...classifyArgumentExpr(a, enclosingParamNames) }));

      const optionKeys = [];
      for (const a of args) {
        if (a.keywordName) optionKeys.push(a.keywordName);
        if (Array.isArray(a.optionKeys)) optionKeys.push(...a.optionKeys);
      }
      const sortedOptKeys = Array.from(new Set(optionKeys)).sort();
      const optionKeysHash = sortedOptKeys.length > 0 ? sha256(sortedOptKeys.join(',')).slice(0, 12) : 'default';

      // Return binding detection
      const rawLineTrim = rawLines[i].trim();
      let returnBinding = null;
      if (/^\s*return\b/.test(rawLineTrim)) {
        returnBinding = 'returned_directly';
      } else {
        const bindM = rawLineTrim.match(/^([^=]+?)\s*=\s*/);
        if (bindM) returnBinding = bindM[1].trim().slice(0, 100);
      }

      const { caughtExceptions, branchGuards } = extractSurroundingContext(enclosing, lineNo);
      const returnUsage = extractReturnValueUsage({
        rawLines,
        strippedLines,
        callLineNo: lineNo,
        enclosing,
        returnBinding,
        exactCallText: (matchText || rawLineTrim).slice(0, 260)
      });

      // Risk flags computed deterministically from call-site anatomy
      const riskFlags = [];
      if (libraryMethod === '<init>' && args.length === 0 && /yaml|objectmapper|documentbuilder|saxparser/i.test(`${libraryClass}`)) {
        riskFlags.push('UNSAFE_DEFAULT_CONSTRUCTOR');
      }
      if (args.some((a) => a.inferredKind === 'param' || a.inferredKind === 'param_derived_call')) {
        riskFlags.push('RECEIVES_METHOD_PARAMETER');
      }
      if (enclosing?.endpoint) {
        riskFlags.push('DIRECT_ENDPOINT_HANDLER');
      }
      if (/\b(?:eval|exec|load|loads|readValue|parse|executeMethod|request|get|post|render|render_template_string|interpolate|replace)\b/i.test(libraryMethod)) {
        riskFlags.push('HIGH_SIGNAL_SINK_METHOD');
      }
      if (sortedOptKeys.some((k) => /verify|ssl|tls|redirect|timeout|mangle|sanitize|allow|constructor|loader/i.test(k))) {
        riskFlags.push('SECURITY_RELEVANT_OPTIONS');
      }
      if (returnUsage.usageKinds.includes('TYPE_CAST_OR_COERCION')) {
        riskFlags.push('RETURN_VALUE_TYPE_CAST');
      }
      if (returnUsage.accessedKeysOrProps.length > 0) {
        riskFlags.push('RETURN_VALUE_STRUCTURED_DEREF');
      }

      callSites.push({
        enclosingFqcn: enclosing?.fqcn || null,
        enclosingSignature: enclosing?.signature || null,
        enclosingStartLine: enclosing?.startLine || lineNo,
        enclosingEndLine: enclosing?.endLine || lineNo,
        packageHint: imp.packageHint || imp.rawImport,
        receiverExpr: receiverExpr || null,
        receiverType: receiverType || null,
        libraryClass: libraryClass || imp.rawImport,
        libraryMethod,
        argArity: args.length,
        args,
        optionKeys: sortedOptKeys,
        optionKeysHash,
        returnBinding,
        returnUsage,
        caughtExceptions,
        branchGuards,
        riskFlags,
        line: lineNo,
        endLine: lineNo,
        exactCallText: (matchText || rawLineTrim).slice(0, 260)
      });
    };

    // Pattern 1: Constructor invocation `new ClassName(args)` + immediate chained call `new ClassName(args).method(args2)`
    for (const m of codeLine.matchAll(/\bnew\s+([A-Z][A-Za-z0-9_]*)(?:<[^>]*>)?\s*\(/g)) {
      const clsName = m[1];
      const imp = aliasToImport.get(clsName) || resolveWildcardClass(clsName);
      if (!imp) continue;
      const openIdx = joinedWindow.indexOf('(', m.index);
      const bal = openIdx >= 0 ? extractBalancedParens(joinedWindow, openIdx) : null;
      const libCls = imp.rawImport.endsWith(`.${clsName}`) ? imp.rawImport : `${imp.packageHint || imp.rawImport.replace(/\.\*$/, '')}.${clsName}`;
      recordSite({
        imp,
        receiverExpr: `new ${clsName}`,
        receiverType: clsName,
        libraryClass: libCls,
        libraryMethod: '<init>',
        bal,
        matchText: `new ${clsName}${bal ? bal.full : '()'}`
      });
      if (bal && bal.endIdx + 1 < joinedWindow.length) {
        const afterCtor = joinedWindow.slice(bal.endIdx + 1);
        const chainM = afterCtor.match(/^\s*\.([A-Za-z_][A-Za-z0-9_]*)\s*\(/);
        if (chainM && !CONTROL_KEYWORDS.has(chainM[1])) {
          const cOpen = bal.endIdx + 1 + afterCtor.indexOf('(', chainM.index);
          const cBal = extractBalancedParens(joinedWindow, cOpen);
          recordSite({
            imp,
            receiverExpr: `new ${clsName}${bal.full}`,
            receiverType: clsName,
            libraryClass: libCls,
            libraryMethod: chainM[1],
            bal: cBal,
            matchText: `new ${clsName}${bal.full}.${chainM[1]}${cBal ? cBal.full : '()'}`
          });
        }
      }
    }

    // Pattern 2: Receiver method invocation `(this.|self.)?receiver.method(args)` + chained factory `.method2(args2)`
    for (const m of codeLine.matchAll(/(?:(?:this|self)\.)?\b([A-Za-z_][A-Za-z0-9_]*)\.([A-Za-z_][A-Za-z0-9_]*)\s*\(/g)) {
      const recv = m[1];
      const meth = m[2];
      if (CONTROL_KEYWORDS.has(meth) || recv === 'this' || recv === 'self') continue;
      const imp = aliasToImport.get(recv) || varToImport.get(recv)?.imp || resolveWildcardClass(recv);
      if (!imp) continue;
      const recType = varToImport.get(recv)?.typeName || imp.importedSymbol || recv;
      const libCls =
        imp.importedSymbol && imp.importedSymbol !== '*' && imp.importedSymbol !== 'default'
          ? imp.rawImport.includes(imp.importedSymbol)
            ? imp.rawImport
            : `${imp.packageHint}.${imp.importedSymbol}`
          : imp.isWildcard
            ? `${imp.packageHint || imp.rawImport.replace(/\.\*$/, '')}.${recType}`
            : imp.rawImport;
      const dotPos = codeLine.indexOf(`${recv}.${meth}`, m.index);
      const openIdx = dotPos >= 0 ? joinedWindow.indexOf('(', dotPos + recv.length + 1) : -1;
      const bal = openIdx >= 0 ? extractBalancedParens(joinedWindow, openIdx) : null;
      recordSite({
        imp,
        receiverExpr: recv,
        receiverType: recType,
        libraryClass: libCls,
        libraryMethod: meth,
        bal,
        matchText: `${recv}.${meth}${bal ? bal.full : '()'}`
      });
      // Capture chained invocation on factory/builder result (e.g. `StringSubstitutor.createInterpolator().replace(s)`)
      if (bal && bal.endIdx + 1 < joinedWindow.length) {
        const afterCall = joinedWindow.slice(bal.endIdx + 1);
        const chainM = afterCall.match(/^\s*\.([A-Za-z_][A-Za-z0-9_]*)\s*\(/);
        if (chainM && !CONTROL_KEYWORDS.has(chainM[1]) && !/^(?:toString|equals|hashCode|trim|length|size|isEmpty)$/.test(chainM[1])) {
          const cOpen = bal.endIdx + 1 + afterCall.indexOf('(', chainM.index);
          const cBal = extractBalancedParens(joinedWindow, cOpen);
          recordSite({
            imp,
            receiverExpr: `${recv}.${meth}${bal.full}`,
            receiverType: recType,
            libraryClass: libCls,
            libraryMethod: chainM[1],
            bal: cBal,
            matchText: `${recv}.${meth}${bal.full}.${chainM[1]}${cBal ? cBal.full : '()'}`
          });
        }
      }
    }

    // Pattern 3: Direct imported function/class call `importedFn(args)` (Python / JS / TS)
    if (ext === '.py' || ['.js', '.jsx', '.mjs', '.cjs', '.ts', '.tsx'].includes(ext)) {
      for (const m of codeLine.matchAll(/(?:^|[^.\w])([A-Za-z_][A-Za-z0-9_]*)\s*\(/g)) {
        const fnAlias = m[1];
        if (CONTROL_KEYWORDS.has(fnAlias)) continue;
        const imp = aliasToImport.get(fnAlias);
        if (!imp) continue;
        const callPos = codeLine.indexOf(`${fnAlias}(`, m.index);
        const openIdx = callPos >= 0 ? joinedWindow.indexOf('(', callPos) : -1;
        const bal = openIdx >= 0 ? extractBalancedParens(joinedWindow, openIdx) : null;
        const isCtor = /^[A-Z]/.test(imp.importedSymbol || fnAlias);
        recordSite({
          imp,
          receiverExpr: fnAlias,
          receiverType: imp.importedSymbol || fnAlias,
          libraryClass: imp.packageHint || imp.rawImport,
          libraryMethod: isCtor ? `${imp.importedSymbol || fnAlias}.<init>` : imp.importedSymbol || fnAlias,
          bal,
          matchText: `${fnAlias}${bal ? bal.full : '()'}`
        });
      }
    }
  }

  return callSites;
}

export function getCodeGraphDbPath(repoDir) {
  return path.join(getStateDir(path.resolve(repoDir)), 'code-graph.sqlite');
}

export function initCodeGraphSchema(db) {
  applySotaSqlitePragmas(db, {
    readonly: false,
    cacheSizeKiB: 32768,
    mmapSizeBytes: 134217728,
    busyTimeoutMs: 15000
  });
  db.exec(`
    CREATE TABLE IF NOT EXISTS code_meta (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS code_files (
      file_id       INTEGER PRIMARY KEY AUTOINCREMENT,
      rel_path      TEXT NOT NULL UNIQUE,
      ext           TEXT NOT NULL,
      role          TEXT NOT NULL,
      sha256        TEXT NOT NULL,
      mtime_ms      REAL,
      file_size     INTEGER,
      line_count    INTEGER NOT NULL,
      module_or_pkg TEXT
    );

    CREATE TABLE IF NOT EXISTS code_symbols (
      symbol_id        INTEGER PRIMARY KEY AUTOINCREMENT,
      file_id          INTEGER NOT NULL REFERENCES code_files(file_id) ON DELETE CASCADE,
      parent_symbol_id INTEGER REFERENCES code_symbols(symbol_id) ON DELETE CASCADE,
      kind             TEXT NOT NULL,
      name             TEXT NOT NULL,
      fqcn             TEXT NOT NULL,
      signature        TEXT,
      return_type      TEXT,
      endpoint         TEXT,
      start_line       INTEGER NOT NULL,
      end_line         INTEGER NOT NULL,
      annotations_json TEXT DEFAULT '[]',
      body_excerpt     TEXT
    );

    CREATE TABLE IF NOT EXISTS symbol_params (
      param_id         INTEGER PRIMARY KEY AUTOINCREMENT,
      symbol_id        INTEGER NOT NULL REFERENCES code_symbols(symbol_id) ON DELETE CASCADE,
      position         INTEGER NOT NULL,
      param_name       TEXT NOT NULL,
      declared_type    TEXT,
      default_value    TEXT,
      annotations_json TEXT DEFAULT '[]'
    );

    CREATE TABLE IF NOT EXISTS file_imports (
      import_id       INTEGER PRIMARY KEY AUTOINCREMENT,
      file_id         INTEGER NOT NULL REFERENCES code_files(file_id) ON DELETE CASCADE,
      raw_import      TEXT NOT NULL,
      package_hint    TEXT,
      imported_symbol TEXT,
      local_alias     TEXT,
      is_wildcard     INTEGER DEFAULT 0,
      line            INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS di_collaborators (
      collab_id        INTEGER PRIMARY KEY AUTOINCREMENT,
      file_id          INTEGER NOT NULL REFERENCES code_files(file_id) ON DELETE CASCADE,
      owner_class      TEXT NOT NULL,
      field_type       TEXT NOT NULL,
      field_name       TEXT NOT NULL,
      annotations_json TEXT DEFAULT '[]',
      line             INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS dto_fields (
      dto_field_id     INTEGER PRIMARY KEY AUTOINCREMENT,
      file_id          INTEGER NOT NULL REFERENCES code_files(file_id) ON DELETE CASCADE,
      dto_class        TEXT NOT NULL,
      field_type       TEXT,
      field_name       TEXT NOT NULL,
      annotations_json TEXT DEFAULT '[]'
    );

    CREATE TABLE IF NOT EXISTS library_call_sites (
      call_id                INTEGER PRIMARY KEY AUTOINCREMENT,
      file_id                INTEGER NOT NULL REFERENCES code_files(file_id) ON DELETE CASCADE,
      enclosing_symbol_id    INTEGER REFERENCES code_symbols(symbol_id) ON DELETE SET NULL,
      package_hint           TEXT NOT NULL,
      receiver_expr          TEXT,
      receiver_type          TEXT,
      library_class          TEXT,
      library_method         TEXT NOT NULL,
      arg_arity              INTEGER NOT NULL DEFAULT 0,
      args_json              TEXT NOT NULL DEFAULT '[]',
      option_keys_json       TEXT NOT NULL DEFAULT '[]',
      option_keys_hash       TEXT DEFAULT 'default',
      return_binding         TEXT,
      return_usage_json      TEXT NOT NULL DEFAULT '{}',
      caught_exceptions_json TEXT NOT NULL DEFAULT '[]',
      branch_guards_json     TEXT NOT NULL DEFAULT '[]',
      risk_flags_json        TEXT NOT NULL DEFAULT '[]',
      line                   INTEGER NOT NULL,
      end_line               INTEGER NOT NULL,
      exact_call_text        TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS code_edges (
      edge_id       INTEGER PRIMARY KEY AUTOINCREMENT,
      src_symbol_id INTEGER NOT NULL REFERENCES code_symbols(symbol_id) ON DELETE CASCADE,
      dst_symbol_id INTEGER NOT NULL REFERENCES code_symbols(symbol_id) ON DELETE CASCADE,
      edge_type     TEXT NOT NULL,
      line          INTEGER,
      metadata_json TEXT DEFAULT '{}'
    );

    CREATE VIRTUAL TABLE IF NOT EXISTS code_graph_fts USING fts5(
      entity_type, rel_path, fqcn, library_method, content_text
    );

    CREATE INDEX IF NOT EXISTS idx_cg_files_role ON code_files(role, rel_path);
    CREATE INDEX IF NOT EXISTS idx_cg_sym_file ON code_symbols(file_id, kind);
    CREATE INDEX IF NOT EXISTS idx_cg_sym_name ON code_symbols(name, kind);
    CREATE INDEX IF NOT EXISTS idx_cg_sym_fqcn ON code_symbols(fqcn);
    CREATE INDEX IF NOT EXISTS idx_cg_sym_endpoint ON code_symbols(endpoint, file_id) WHERE endpoint IS NOT NULL;
    CREATE INDEX IF NOT EXISTS idx_cg_params_sym ON symbol_params(symbol_id, position);
    CREATE INDEX IF NOT EXISTS idx_cg_imp_file ON file_imports(file_id);
    CREATE INDEX IF NOT EXISTS idx_cg_imp_pkg ON file_imports(package_hint, file_id);
    CREATE INDEX IF NOT EXISTS idx_cg_lcs_file ON library_call_sites(file_id);
    CREATE INDEX IF NOT EXISTS idx_cg_lcs_pkg ON library_call_sites(package_hint, library_method);
    CREATE INDEX IF NOT EXISTS idx_cg_lcs_pkg_file_cover ON library_call_sites(package_hint, file_id, enclosing_symbol_id, library_method, line);
    CREATE INDEX IF NOT EXISTS idx_cg_lcs_enc ON library_call_sites(enclosing_symbol_id);
    CREATE INDEX IF NOT EXISTS idx_cg_edges_src ON code_edges(src_symbol_id, edge_type, dst_symbol_id);
    CREATE INDEX IF NOT EXISTS idx_cg_edges_dst ON code_edges(dst_symbol_id, edge_type, src_symbol_id);
    CREATE INDEX IF NOT EXISTS idx_cg_dto_file ON dto_fields(file_id);
    CREATE INDEX IF NOT EXISTS idx_cg_dto_cls ON dto_fields(dto_class);
    CREATE INDEX IF NOT EXISTS idx_cg_di_file ON di_collaborators(file_id);
  `);
  // Backward-compatible column migration for pre-existing code-graph.sqlite files
  const cfCols = db.prepare('PRAGMA table_info(code_files)').all();
  if (!cfCols.some((c) => c.name === 'mtime_ms')) db.exec('ALTER TABLE code_files ADD COLUMN mtime_ms REAL;');
  if (!cfCols.some((c) => c.name === 'file_size')) db.exec('ALTER TABLE code_files ADD COLUMN file_size INTEGER;');
  const lcsCols = db.prepare('PRAGMA table_info(library_call_sites)').all();
  if (!lcsCols.some((c) => c.name === 'return_usage_json')) {
    db.exec("ALTER TABLE library_call_sites ADD COLUMN return_usage_json TEXT NOT NULL DEFAULT '{}';");
  }
}

/**
 * Builds or incrementally updates the per-repository SQLite Code Knowledge Graph
 * (`.foss-remediator/code-graph.sqlite`) with zero external runtime dependencies.
 * Supports an optional `parserHook` (e.g., Tree-sitter / native AST extractor) when available.
 */
export function buildCodeGraphSqlite(repoDir, { ecosystem = 'unknown', profile = null, parserHook = null } = {}) {
  const absRoot = path.resolve(repoDir);
  const activeProfile = profile || getEcosystemProfile(ecosystem, absRoot);
  const dbPath = getCodeGraphDbPath(absRoot);
  fs.mkdirSync(path.dirname(dbPath), { recursive: true });

  const db = new DatabaseSync(dbPath);
  try {
    initCodeGraphSchema(db);

    const extraIgnore = new Set(activeProfile?.ignoreDirs || []);
    const extraExts = new Set((activeProfile?.extensions || []).map((e) => e.toLowerCase()));
    if (fs.existsSync(path.join(absRoot, '.opencode', 'plugins', 'foss-guardrail.ts')) && !fs.existsSync(path.join(absRoot, 'harness', 'run-java-demo.mjs'))) {
      extraIgnore.add('harness');
      extraIgnore.add('adapters');
    }

    const indexBounds = resolveGraphBounds('code-index');
    const rawWalked = walkRepoFiles(absRoot, absRoot, [], extraIgnore, extraExts);
    const walked = rawWalked.length > indexBounds.maxFiles ? rawWalked.slice(0, indexBounds.maxFiles) : rawWalked;
    const walkedRelSet = new Set(walked.map((w) => w.rel));

    const existingRows = db.prepare('SELECT file_id, rel_path, sha256, mtime_ms, file_size FROM code_files').all();
    const existingByRel = new Map(existingRows.map((r) => [r.rel_path, r]));

    // Stat-first pre-check: skip readFileSync + SHA-256 + write transaction completely when 0 files changed!
    const deletedRows = existingRows.filter((row) => !walkedRelSet.has(row.rel_path));
    const candidateFiles = [];
    for (const item of walked) {
      let st;
      try {
        st = fs.statSync(item.full);
      } catch {
        continue;
      }
      if (st.size > 512 * 1024) continue; // Skip >512 KB generated/minified bundles
      const prev = existingByRel.get(item.rel);
      if (prev && prev.mtime_ms != null && prev.file_size != null && Math.abs(prev.mtime_ms - st.mtimeMs) < 1 && prev.file_size === st.size) {
        continue;
      }
      candidateFiles.push({ ...item, mtimeMs: st.mtimeMs, fileSize: st.size, prev });
    }

    let filesAddedOrUpdated = 0;
    let filesDeleted = 0;
    const changedFileIds = [];

    if (deletedRows.length > 0 || candidateFiles.length > 0) {
    db.exec('BEGIN IMMEDIATE;');
    try {
      // Remove deleted files cleanly (CASCADE removes their symbols, params, imports, call sites & edges)
      const delFileStmt = db.prepare('DELETE FROM code_files WHERE file_id = ?');
      for (const row of deletedRows) {
        delFileStmt.run(row.file_id);
        filesDeleted += 1;
      }

      const insertFile = db.prepare(
        'INSERT INTO code_files (rel_path, ext, role, sha256, mtime_ms, file_size, line_count, module_or_pkg) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
      );
      const updateFileStat = db.prepare('UPDATE code_files SET mtime_ms = ?, file_size = ? WHERE file_id = ?');
      const insertSymbol = db.prepare(
        `INSERT INTO code_symbols
         (file_id, parent_symbol_id, kind, name, fqcn, signature, return_type, endpoint, start_line, end_line, annotations_json, body_excerpt)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      );
      const insertParam = db.prepare(
        'INSERT INTO symbol_params (symbol_id, position, param_name, declared_type, default_value, annotations_json) VALUES (?, ?, ?, ?, ?, ?)'
      );
      const insertImport = db.prepare(
        'INSERT INTO file_imports (file_id, raw_import, package_hint, imported_symbol, local_alias, is_wildcard, line) VALUES (?, ?, ?, ?, ?, ?, ?)'
      );
      const insertDi = db.prepare(
        'INSERT INTO di_collaborators (file_id, owner_class, field_type, field_name, annotations_json, line) VALUES (?, ?, ?, ?, ?, ?)'
      );
      const insertDto = db.prepare(
        'INSERT INTO dto_fields (file_id, dto_class, field_type, field_name, annotations_json) VALUES (?, ?, ?, ?, ?)'
      );
      const insertCallSite = db.prepare(
        `INSERT INTO library_call_sites
         (file_id, enclosing_symbol_id, package_hint, receiver_expr, receiver_type, library_class, library_method,
          arg_arity, args_json, option_keys_json, option_keys_hash, return_binding, return_usage_json, caught_exceptions_json,
          branch_guards_json, risk_flags_json, line, end_line, exact_call_text)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      );

      for (const item of candidateFiles) {
        const raw = fs.readFileSync(item.full, 'utf8');
        const hash = sha256(raw);
        const prev = item.prev;
        if (prev && prev.sha256 === hash) {
          updateFileStat.run(item.mtimeMs, item.fileSize, prev.file_id);
          continue;
        }

        filesAddedOrUpdated += 1;
        if (prev) {
          delFileStmt.run(prev.file_id);
        }

        const role = classifyFileRole(item.rel, raw, activeProfile);
        const strippedLines = stripCommentsPreservingLines(raw, item.ext).split(/\r?\n/);
        const lineCount = raw.split(/\r?\n/).length;

        const hookRes = typeof parserHook === 'function' ? parserHook({ relPath: item.rel, ext: item.ext, raw, role }) : null;
        const imports = hookRes?.imports || extractDetailedImports(raw, item.ext);
        const extracted = hookRes?.symbols
          ? {
              pkgMatch: hookRes.pkgMatch || '',
              symbols: hookRes.symbols,
              diCollaborators: hookRes.diCollaborators || [],
              dtoFields: hookRes.dtoFields || []
            }
          : extractSymbolsAndFields(raw, strippedLines, item.rel, item.ext, role);

        const callSites =
          hookRes?.callSites ||
          (role !== 'test' && role !== 'manifest'
            ? extractLibraryCallSites({ rawContent: raw, strippedLines, imports, symbols: extracted.symbols, ext: item.ext })
            : []);

        const fileInfo = insertFile.run(item.rel, item.ext, role, hash, item.mtimeMs, item.fileSize, lineCount, extracted.pkgMatch || null);
        const fileId = Number(fileInfo.lastInsertRowid);
        changedFileIds.push(fileId);

        const symIdByFqcn = new Map();
        for (const s of extracted.symbols) {
          const symInfo = insertSymbol.run(
            fileId,
            null,
            s.kind,
            s.name,
            s.fqcn,
            s.signature || null,
            s.returnType || null,
            s.endpoint || null,
            s.startLine,
            s.endLine,
            JSON.stringify(s.annotations || []),
            s.bodyExcerpt || null
          );
          const symId = Number(symInfo.lastInsertRowid);
          symIdByFqcn.set(s.fqcn, symId);
          for (const p of s.params || []) {
            insertParam.run(symId, p.position, p.paramName, p.declaredType || null, p.defaultValue || null, JSON.stringify(p.annotations || []));
          }
        }

        for (const imp of imports) {
          insertImport.run(fileId, imp.rawImport, imp.packageHint || null, imp.importedSymbol || null, imp.localAlias || null, imp.isWildcard ? 1 : 0, imp.line);
        }

        for (const di of extracted.diCollaborators || []) {
          insertDi.run(fileId, di.className, di.fieldType, di.fieldName, JSON.stringify(di.annotations || []), di.line);
        }

        for (const df of extracted.dtoFields || []) {
          insertDto.run(fileId, df.className, df.fieldType || null, df.fieldName, JSON.stringify(df.annotations || []));
        }

        for (const cs of callSites) {
          const encId = cs.enclosingFqcn ? symIdByFqcn.get(cs.enclosingFqcn) || null : null;
          insertCallSite.run(
            fileId,
            encId,
            cs.packageHint,
            cs.receiverExpr,
            cs.receiverType,
            cs.libraryClass,
            cs.libraryMethod,
            cs.argArity,
            JSON.stringify(cs.args || []),
            JSON.stringify(cs.optionKeys || []),
            cs.optionKeysHash || 'default',
            cs.returnBinding,
            JSON.stringify(cs.returnUsage || {}),
            JSON.stringify(cs.caughtExceptions || []),
            JSON.stringify(cs.branchGuards || []),
            JSON.stringify(cs.riskFlags || []),
            cs.line,
            cs.endLine,
            cs.exactCallText
          );
        }
      }

      // Rebuild inter-symbol edges & FTS index whenever any file changed (fast O(S) in-memory Map lookup!)
      if (filesAddedOrUpdated > 0 || filesDeleted > 0) {
        db.exec('DELETE FROM code_edges; DELETE FROM code_graph_fts;');
        const allSyms = db
          .prepare(
            `SELECT s.symbol_id, s.file_id, s.kind, s.name, s.fqcn, s.signature, s.endpoint, s.body_excerpt, f.rel_path, f.role
             FROM code_symbols s JOIN code_files f ON f.file_id = s.file_id`
          )
          .all();

        const targetSymsByName = new Map();
        const dtoSymsByName = new Map();
        for (const s of allSyms) {
          if (s.name && s.name.length >= 3 && !CONTROL_KEYWORDS.has(s.name)) {
            if (['method', 'function', 'endpoint', 'class', 'interface'].includes(s.kind)) {
              if (!targetSymsByName.has(s.name)) targetSymsByName.set(s.name, []);
              targetSymsByName.get(s.name).push(s);
            }
            if (s.kind === 'dto' || s.role === 'model') {
              dtoSymsByName.set(s.name, s);
            }
          }
        }

        const insertEdge = db.prepare(
          'INSERT INTO code_edges (src_symbol_id, dst_symbol_id, edge_type, line, metadata_json) VALUES (?, ?, ?, ?, ?)'
        );
        const insertFts = db.prepare(
          'INSERT INTO code_graph_fts (entity_type, rel_path, fqcn, library_method, content_text) VALUES (?, ?, ?, ?, ?)'
        );

        const edgeSeen = new Set();
        const edgesPerFile = new Map();
        const addEdge = (srcId, dstId, type, meta = {}, srcFileId = null) => {
          if (srcId === dstId) return;
          if (srcFileId != null) {
            const curCnt = edgesPerFile.get(srcFileId) || 0;
            if (curCnt >= indexBounds.maxEdgesPerFile) return;
          }
          const k = `${srcId}:${dstId}:${type}`;
          if (edgeSeen.has(k)) return;
          edgeSeen.add(k);
          if (srcFileId != null) edgesPerFile.set(srcFileId, (edgesPerFile.get(srcFileId) || 0) + 1);
          insertEdge.run(srcId, dstId, type, null, JSON.stringify(meta));
        };

        for (const src of allSyms) {
          const body = String(src.body_excerpt || '');
          const sig = String(src.signature || '');
          insertFts.run(src.kind, src.rel_path, src.fqcn, '', `${sig}\n${body.slice(0, 500)}`);

          // CALLS / TESTED_BY edges based on invoked identifiers inside enclosing body
          const invokedNames = new Set();
          for (const cm of body.matchAll(/\b([A-Za-z_][A-Za-z0-9_]{2,})\s*\(/g)) {
            if (!CONTROL_KEYWORDS.has(cm[1])) invokedNames.add(cm[1]);
          }
          // For test cases, also link class/endpoint mentions in test body
          if (src.role === 'test' || src.kind === 'test_case') {
            for (const tm of body.matchAll(/\b([A-Z][A-Za-z0-9_]{2,})\b/g)) {
              invokedNames.add(tm[1]);
            }
          }
          for (const name of invokedNames) {
            const targets = targetSymsByName.get(name);
            if (!targets) continue;
            // Cap generic method-name fan-out (e.g. get/set/init/toString) to prevent O(S^2) edge explosion!
            if (targets.length > 8 && src.role !== 'test' && src.kind !== 'test_case') continue;
            for (const dst of targets) {
              if (dst.symbol_id === src.symbol_id) continue;
              if (src.role === 'test' || src.kind === 'test_case') {
                if (dst.role !== 'test') addEdge(dst.symbol_id, src.symbol_id, 'TESTED_BY', { testFile: src.rel_path }, src.file_id);
              } else if (dst.role !== 'test') {
                addEdge(src.symbol_id, dst.symbol_id, 'CALLS', { via: name }, src.file_id);
              }
            }
          }

          // USES_DTO edges from signature/parameter types
          for (const tok of `${sig} ${body.slice(0, 400)}`.match(/\b[A-Z][A-Za-z0-9_]{2,}\b/g) || []) {
            const dto = dtoSymsByName.get(tok);
            if (dto && dto.symbol_id !== src.symbol_id) {
              addEdge(src.symbol_id, dto.symbol_id, 'USES_DTO', { dtoName: dto.name }, src.file_id);
            }
          }
        }

        // Index library_call_sites in FTS5 as well
        const allCalls = db
          .prepare(
            `SELECT lcs.library_class, lcs.library_method, lcs.exact_call_text, lcs.args_json, f.rel_path, COALESCE(s.fqcn, f.rel_path) AS fqcn
             FROM library_call_sites lcs
             JOIN code_files f ON f.file_id = lcs.file_id
             LEFT JOIN code_symbols s ON s.symbol_id = lcs.enclosing_symbol_id`
          )
          .all();
        for (const c of allCalls) {
          insertFts.run('library_call_site', c.rel_path, c.fqcn, `${c.library_class}.${c.library_method}`, `${c.exact_call_text} ${c.args_json}`);
        }
      }

      const graphHash = sha256(
        db
          .prepare('SELECT rel_path, sha256 FROM code_files ORDER BY rel_path')
          .all()
          .map((r) => `${r.rel_path}:${r.sha256}`)
          .join('\n')
      );
      db.prepare('INSERT OR REPLACE INTO code_meta (key, value) VALUES (?, ?)').run('graph_sha256', graphHash);
      db.prepare('INSERT OR REPLACE INTO code_meta (key, value) VALUES (?, ?)').run('ecosystem', ecosystem);
      db.prepare('INSERT OR REPLACE INTO code_meta (key, value) VALUES (?, ?)').run('updated_at', new Date().toISOString());

      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
    runSqliteMaintenance(db, { readonly: false, fullAnalyze: filesAddedOrUpdated >= 10 });
    }

    const stats = {
      dbPath,
      ecosystem,
      graphSha256: db.prepare("SELECT value FROM code_meta WHERE key = 'graph_sha256'").get()?.value || null,
      filesTotal: db.prepare('SELECT COUNT(*) AS c FROM code_files').get().c,
      symbolsTotal: db.prepare('SELECT COUNT(*) AS c FROM code_symbols').get().c,
      libraryCallSitesTotal: db.prepare('SELECT COUNT(*) AS c FROM library_call_sites').get().c,
      edgesTotal: db.prepare('SELECT COUNT(*) AS c FROM code_edges').get().c,
      filesAddedOrUpdated,
      filesDeleted
    };
    return stats;
  } finally {
    db.close();
  }
}

/**
 * Opens a single read-only SQLite connection to `.foss-remediator/code-graph.sqlite` with SOTA PRAGMAs
 * and passes it to `fn(db)`, eliminating repeated open/PRAGMA/close overhead across per-CVE query loops.
 */
export function withCodeGraphReadOnly(repoDir, fn, { ecosystem = 'unknown', ensureBuilt = false } = {}) {
  const absRoot = path.resolve(repoDir);
  const dbPath = getCodeGraphDbPath(absRoot);
  if (ensureBuilt || !fs.existsSync(dbPath)) {
    buildCodeGraphSqlite(absRoot, { ecosystem });
  }
  const db = new DatabaseSync(dbPath, { readOnly: true });
  try {
    applySotaSqlitePragmas(db, { readonly: true, cacheSizeKiB: 32768, mmapSizeBytes: 134217728, busyTimeoutMs: 15000 });
    return fn(db, dbPath);
  } finally {
    db.close();
  }
}

/**
 * Recursive SQLite CTE query extracting complete, repo-specific, method-and-parameter-level
 * call-site anatomy for a target library / CVE:
 *   Endpoint -> Controller.method(params) -> Service.method(params) -> LibraryClass.libraryMethod(args/options)
 * plus exact DTO schemas, DI collaborators safe to mock, forbidden-to-mock prefixes,
 * surrounding caught exceptions & branch guards, and existing covering tests.
 */
export function queryMethodParamContext(
  repoDir,
  {
    packageKey = null,
    importPrefixes = [],
    symbolPatterns = [],
    cveId = null,
    ecosystem = 'unknown',
    maxCallSites = 12,
    maxTokens = 3000,
    maxDepth = undefined,
    maxVisitedNodes = undefined,
    maxBranchesPerNode = undefined,
    maxPaths = undefined,
    maxContextBytes = undefined,
    ensureBuilt = true,
    db: sharedDb = null
  } = {}
) {
  const absRoot = path.resolve(repoDir);
  const dbPath = getCodeGraphDbPath(absRoot);
  if (!sharedDb && (ensureBuilt || !fs.existsSync(dbPath))) {
    buildCodeGraphSqlite(absRoot, { ecosystem });
  }

  const ownsDb = !sharedDb;
  const db = sharedDb || new DatabaseSync(dbPath, { readOnly: true });
  try {
    if (ownsDb) {
      applySotaSqlitePragmas(db, { readonly: true, cacheSizeKiB: 32768, mmapSizeBytes: 134217728, busyTimeoutMs: 15000 });
    }
    const pkgTokens = new Set();
    for (const p of importPrefixes || []) {
      const clean = String(p || '').trim().toLowerCase();
      if (clean) pkgTokens.add(clean);
    }
    if (packageKey) {
      const pk = String(packageKey).trim().toLowerCase();
      pkgTokens.add(pk);
      const artifact = pk.includes(':') ? pk.split(':')[1] : pk.replace(/^@[^/]+\//, '');
      if (artifact) {
        pkgTokens.add(artifact);
        pkgTokens.add(artifact.replace(/-/g, '_'));
        pkgTokens.add(artifact.replace(/[-_]/g, ''));
      }
    }
    const tokenList = Array.from(pkgTokens);
    const symRegexes = (symbolPatterns || []).map((p) => {
      try {
        return new RegExp(p, 'i');
      } catch {
        return null;
      }
    }).filter(Boolean);

    // Push package/prefix filtering directly into SQLite WHERE clause when no regex fallback is required
    // (eliminates loading every library_call_sites row into JS memory on large monorepos!)
    let sqlWhere = '';
    const sqlParams = [];
    if (tokenList.length > 0 && symRegexes.length === 0) {
      const likeClauses = [];
      for (const tok of tokenList) {
        const pat = `%${tok}%`;
        likeClauses.push(
          `(LOWER(COALESCE(lcs.package_hint, '')) LIKE ? OR LOWER(COALESCE(lcs.library_class, '')) LIKE ? OR LOWER(COALESCE(lcs.receiver_type, '')) LIKE ? OR REPLACE(REPLACE(LOWER(COALESCE(lcs.package_hint, '')), '-', ''), '_', '') LIKE ?)`
        );
        sqlParams.push(pat, pat, pat, pat);
      }
      sqlWhere = `WHERE ${likeClauses.join(' OR ')}`;
    }

    const allSites = db
      .prepare(
        `SELECT lcs.*, f.rel_path, f.role, f.ext,
                s.symbol_id AS enc_id, s.fqcn AS enc_fqcn, s.name AS enc_name, s.signature AS enc_sig,
                s.return_type AS enc_ret, s.endpoint AS enc_endpoint, s.start_line AS enc_start,
                s.end_line AS enc_end, s.body_excerpt AS enc_body
         FROM library_call_sites lcs
         JOIN code_files f ON f.file_id = lcs.file_id
         LEFT JOIN code_symbols s ON s.symbol_id = lcs.enclosing_symbol_id
         ${sqlWhere}
         ORDER BY f.rel_path, lcs.line`
      )
      .all(...sqlParams);

    const matchedSites = allSites.filter((row) => {
      const hay = `${row.package_hint || ''} ${row.library_class || ''} ${row.receiver_type || ''}`.toLowerCase();
      const pkgHit =
        tokenList.length === 0 ||
        tokenList.some((tok) => hay.includes(tok) || hay.replace(/[-_]/g, '').includes(tok));
      if (pkgHit) return true;
      if (symRegexes.length > 0) {
        return symRegexes.some((re) => re.test(`${row.library_class}.${row.library_method} ${row.exact_call_text}`));
      }
      return false;
    });

    const paramsStmt = db.prepare(
      'SELECT position, param_name, declared_type, default_value, annotations_json FROM symbol_params WHERE symbol_id = ? ORDER BY position'
    );
    const diStmt = db.prepare(
      'SELECT owner_class, field_type, field_name, annotations_json, line FROM di_collaborators WHERE file_id = ?'
    );
    const dtoByEdgeStmt = db.prepare(
      `SELECT DISTINCT s.name AS dto_name, s.fqcn, f.rel_path
       FROM code_edges e
       JOIN code_symbols s ON s.symbol_id = e.dst_symbol_id
       JOIN code_files f ON f.file_id = s.file_id
       WHERE e.src_symbol_id = ? AND e.edge_type = 'USES_DTO'`
    );
    const dtoFieldsStmt = db.prepare('SELECT field_type, field_name, annotations_json FROM dto_fields WHERE dto_class = ?');
    const testsStmt = db.prepare(
      `SELECT DISTINCT s.fqcn, s.name, f.rel_path
       FROM code_edges e
       JOIN code_symbols s ON s.symbol_id = e.dst_symbol_id
       JOIN code_files f ON f.file_id = s.file_id
       WHERE e.src_symbol_id = ? AND e.edge_type = 'TESTED_BY'`
    );
    const directCallersStmt = db.prepare(
      `SELECT DISTINCT p.fqcn, p.name, p.signature, p.endpoint, p.start_line, p.body_excerpt, pf.rel_path
       FROM code_edges e
       JOIN code_symbols p ON p.symbol_id = e.src_symbol_id
       JOIN code_files pf ON pf.file_id = p.file_id
       WHERE e.dst_symbol_id = ? AND e.edge_type = 'CALLS' AND pf.role != 'test'
       LIMIT 2`
    );
    // Hard-bounded iterative BFS over indexed `idx_cg_edges_dst` (replaces unbounded WITH RECURSIVE
    // that could materialize millions of diamond paths / GBs of temp RAM before LIMIT on dense monorepos!)
    const callChainBounds = resolveGraphBounds('call-chain', {
      maxCallSites,
      maxDepth,
      maxVisitedNodes,
      maxBranchesPerNode,
      maxPaths,
      maxContextBytes
    });
    const seedSymStmt = db.prepare(
      `SELECT s.symbol_id, s.fqcn, s.endpoint, f.rel_path, s.signature
       FROM code_symbols s JOIN code_files f ON f.file_id = s.file_id
       WHERE s.symbol_id = ?`
    );
    const parentCallersStmt = db.prepare(
      `SELECT p.symbol_id, p.fqcn, p.endpoint, pf.rel_path, p.signature
       FROM code_edges e
       JOIN code_symbols p ON p.symbol_id = e.src_symbol_id
       JOIN code_files pf ON pf.file_id = p.file_id
       WHERE e.dst_symbol_id = ? AND e.edge_type = 'CALLS'
       LIMIT ?`
    );
    let graphTraversalTruncated = false;
    let totalReverseNodesVisited = 0;

    const traceBoundedReverseChains = (startSymId) => {
      const root = seedSymStmt.get(startSymId);
      if (!root) return [];
      const visited = new Set([root.symbol_id]);
      const queue = [
        {
          sym_id: root.symbol_id,
          depth: 0,
          path_fqcn: root.fqcn,
          endpoint: root.endpoint || null,
          rel_path: root.rel_path,
          sig: root.signature
        }
      ];
      let head = 0;
      const results = [queue[0]];
      while (head < queue.length) {
        const cur = queue[head++];
        if (cur.depth >= callChainBounds.maxDepth) {
          if (!graphTraversalTruncated && parentCallersStmt.all(cur.sym_id, 1).length > 0) {
            graphTraversalTruncated = true;
          }
          continue;
        }
        const parents = parentCallersStmt.all(cur.sym_id, callChainBounds.maxBranchesPerNode);
        if (parents.length >= callChainBounds.maxBranchesPerNode) {
          graphTraversalTruncated = true;
        }
        for (const p of parents) {
          if (visited.has(p.symbol_id)) continue;
          if (visited.size >= callChainBounds.maxVisitedNodes) {
            graphTraversalTruncated = true;
            break;
          }
          visited.add(p.symbol_id);
          const nextNode = {
            sym_id: p.symbol_id,
            depth: cur.depth + 1,
            path_fqcn: `${p.fqcn} -> ${cur.path_fqcn}`,
            endpoint: p.endpoint || cur.endpoint || null,
            rel_path: p.rel_path,
            sig: p.signature
          };
          queue.push(nextNode);
          results.push(nextNode);
        }
        if (visited.size >= callChainBounds.maxVisitedNodes) break;
      }
      totalReverseNodesVisited += visited.size;
      results.sort((a, b) => (b.endpoint ? 1 : 0) - (a.endpoint ? 1 : 0) || b.depth - a.depth);
      return results.slice(0, 6);
    };

    const callSiteGraph = [];
    const distinctLibraryMethods = new Set();
    const allEntryEndpoints = new Set();
    const allDiCollaborators = new Map();
    const allDtoSchemas = new Map();
    const allCoveringTests = new Set();

    let tokenBudgetUsed = 0;
    let contextBytesUsed = 0;
    const effectiveMaxCallSites = Math.min(callChainBounds.maxCallSites, Math.max(1, Number(maxCallSites) || callChainBounds.maxCallSites));

    for (const row of matchedSites.slice(0, effectiveMaxCallSites)) {
      if (contextBytesUsed >= callChainBounds.maxContextBytes) {
        graphTraversalTruncated = true;
        break;
      }
      const encParams = row.enc_id
        ? paramsStmt.all(row.enc_id).map((p) => ({
            position: p.position,
            name: p.param_name,
            type: p.declared_type,
            defaultValue: p.default_value,
            annotations: JSON.parse(p.annotations_json || '[]')
          }))
        : [];

      const chains = row.enc_id ? traceBoundedReverseChains(row.enc_id) : [];
      const entryChains = chains.map((c) => (c.endpoint ? `${c.endpoint} :: ${c.path_fqcn}` : c.path_fqcn));
      for (const c of chains) {
        if (c.endpoint) allEntryEndpoints.add(`${c.endpoint} (${c.rel_path})`);
      }
      if (row.enc_endpoint) allEntryEndpoints.add(`${row.enc_endpoint} (${row.rel_path})`);

      const diList = diStmt.all(row.file_id).map((d) => ({
        ownerClass: d.owner_class,
        fieldType: d.field_type,
        fieldName: d.field_name,
        annotations: JSON.parse(d.annotations_json || '[]')
      }));
      for (const d of diList) allDiCollaborators.set(`${d.fieldType}:${d.fieldName}`, d);

      const dtoSchemas = [];
      if (row.enc_id) {
        for (const d of dtoByEdgeStmt.all(row.enc_id)) {
          const fields = dtoFieldsStmt.all(d.dto_name).map((f) => ({
            type: f.field_type,
            name: f.field_name,
            annotations: JSON.parse(f.annotations_json || '[]')
          }));
          const schemaObj = { name: d.dto_name, fqcn: d.fqcn, file: d.rel_path, fields };
          dtoSchemas.push(schemaObj);
          allDtoSchemas.set(d.dto_name, schemaObj);
        }
      }

      const coveringTests = row.enc_id
        ? testsStmt.all(row.enc_id).map((t) => ({ file: t.rel_path, testName: t.name, fqcn: t.fqcn }))
        : [];
      for (const t of coveringTests) allCoveringTests.add(t.file);

      const args = JSON.parse(row.args_json || '[]');
      const optionKeys = JSON.parse(row.option_keys_json || '[]');
      const returnUsage = (() => {
        try {
          const parsed = JSON.parse(row.return_usage_json || '{}');
          return parsed && typeof parsed === 'object' ? parsed : {};
        } catch {
          return {};
        }
      })();
      const caughtExceptions = JSON.parse(row.caught_exceptions_json || '[]');
      const branchGuards = JSON.parse(row.branch_guards_json || '[]');
      const riskFlags = JSON.parse(row.risk_flags_json || '[]');

      // When the enclosing method returns the library output directly (or wraps it), include up to 2 direct caller excerpts
      // so test generation sees how upstream Controllers/Services consume the returned value!
      const callerUsageSnippets = [];
      if (row.enc_id && (returnUsage.returnedDirectly || row.return_binding === 'returned_directly')) {
        for (const caller of directCallersStmt.all(row.enc_id)) {
          if (!caller.body_excerpt) continue;
          callerUsageSnippets.push({
            callerFqcn: caller.fqcn,
            file: caller.rel_path,
            endpoint: caller.endpoint || null,
            signature: caller.signature || null,
            excerpt: String(caller.body_excerpt).slice(0, 700)
          });
        }
      }
      if (callerUsageSnippets.length > 0) {
        returnUsage.callerUsageSnippets = callerUsageSnippets;
      }

      distinctLibraryMethods.add(`${row.library_class}.${row.library_method}`);

      let bodyExcerpt = row.enc_body || row.exact_call_text;
      const bodyTokens = estimateTokens(bodyExcerpt);
      if (tokenBudgetUsed + bodyTokens > maxTokens) {
        bodyExcerpt = String(bodyExcerpt).slice(0, Math.max(200, (maxTokens - tokenBudgetUsed) * 4));
      }
      tokenBudgetUsed += estimateTokens(bodyExcerpt) + 60;

      const siteObj = {
        siteKey: `${row.rel_path}:${row.line}:${row.library_method}`,
        file: row.rel_path,
        role: row.role,
        line: row.line,
        endLine: row.end_line,
        entryChains,
        callChainDepth: chains.length > 0 ? chains[0].depth : 0,
        enclosingMethod: {
          fqcn: row.enc_fqcn || row.rel_path,
          name: row.enc_name || path.basename(row.rel_path, row.ext),
          signature: row.enc_sig || null,
          returnType: row.enc_ret || null,
          endpoint: row.enc_endpoint || null,
          params: encParams,
          startLine: row.enc_start || row.line,
          endLine: row.enc_end || row.end_line,
          body: bodyExcerpt
        },
        invocation: {
          packageHint: row.package_hint,
          libraryClass: row.library_class,
          libraryMethod: row.library_method,
          receiverExpr: row.receiver_expr,
          receiverType: row.receiver_type,
          argArity: row.arg_arity,
          args,
          optionKeys,
          optionKeysHash: row.option_keys_hash || 'default',
          returnBinding: row.return_binding,
          returnUsage,
          caughtExceptions,
          branchGuards,
          riskFlags,
          exactCallText: row.exact_call_text
        },
        dtoSchemas,
        diCollaboratorsToMock: diList,
        existingCoveringTests: coveringTests
      };
      contextBytesUsed += Buffer.byteLength(JSON.stringify(siteObj), 'utf8');
      callSiteGraph.push(siteObj);
    }

    return {
      schemaVersion: '2.0.0',
      dbPath,
      graphSha256: db.prepare("SELECT value FROM code_meta WHERE key = 'graph_sha256'").get()?.value || null,
      cveId: cveId || null,
      packageKey: packageKey || null,
      totalMatchedCallSites: matchedSites.length,
      distinctLibraryMethods: Array.from(distinctLibraryMethods),
      entryEndpoints: Array.from(allEntryEndpoints),
      diCollaboratorsToMock: Array.from(allDiCollaborators.values()),
      dtoSchemas: Array.from(allDtoSchemas.values()),
      existingCoveringTests: Array.from(allCoveringTests),
      estimatedTokens: tokenBudgetUsed,
      traversalBounds: {
        maxDepth: callChainBounds.maxDepth,
        maxVisitedNodes: callChainBounds.maxVisitedNodes,
        maxContextBytes: callChainBounds.maxContextBytes,
        contextBytesUsed,
        totalReverseNodesVisited,
        truncated: graphTraversalTruncated || matchedSites.length > effectiveMaxCallSites
      },
      callSiteGraph
    };
  } finally {
    if (ownsDb) db.close();
  }
}

/**
 * Full-text & symbol lookup in `.foss-remediator/code-graph.sqlite` for fast dynamic build-failure
 * localization (mapping compiler/runtime symbol errors directly to exact repo call sites & callers).
 */
export function queryCodeGraphBySymbol(repoDir, { query, limit = 10, ecosystem = 'unknown', db: sharedDb = null } = {}) {
  const absRoot = path.resolve(repoDir);
  const dbPath = getCodeGraphDbPath(absRoot);
  if (!sharedDb && !fs.existsSync(dbPath)) {
    buildCodeGraphSqlite(absRoot, { ecosystem });
  }
  const clean = String(query || '')
    .replace(/[^A-Za-z0-9_.\s]/g, ' ')
    .trim();
  if (!clean) return { query: '', matches: [] };

  const ownsDb = !sharedDb;
  const db = sharedDb || new DatabaseSync(dbPath, { readOnly: true });
  try {
    if (ownsDb) {
      applySotaSqlitePragmas(db, { readonly: true, cacheSizeKiB: 32768, mmapSizeBytes: 134217728, busyTimeoutMs: 15000 });
    }
    const tokens = clean
      .split(/\s+/)
      .filter((t) => t.length >= 2)
      .slice(0, 6);
    const ftsQuery = tokens.map((t) => `"${t.replace(/"/g, '')}"`).join(' OR ');
    let ftsMatches = [];
    if (ftsQuery) {
      try {
        ftsMatches = db
          .prepare(
            `SELECT entity_type, rel_path, fqcn, library_method, substr(content_text, 1, 240) AS excerpt
             FROM code_graph_fts
             WHERE code_graph_fts MATCH ?
             LIMIT ?`
          )
          .all(ftsQuery, Math.max(1, Math.min(30, Number(limit) || 10)));
      } catch {
        ftsMatches = [];
      }
    }
    const exactSyms = db
      .prepare(
        `SELECT s.kind, s.name, s.fqcn, s.signature, s.start_line, s.end_line, f.rel_path
         FROM code_symbols s JOIN code_files f ON f.file_id = s.file_id
         WHERE LOWER(s.name) LIKE ? OR LOWER(s.fqcn) LIKE ?
         LIMIT ?`
      )
      .all(`%${clean.toLowerCase()}%`, `%${clean.toLowerCase()}%`, Math.max(1, Math.min(20, Number(limit) || 10)));

    return { query: clean, exactSymbols: exactSyms, ftsMatches };
  } finally {
    if (ownsDb) db.close();
  }
}

/**
 * Parses a canonical Sourcegraph SCIP symbol string:
 *   `<scheme> <manager> <package> <version> <descriptors...>`
 * Examples:
 *   `scip-java maven com.fasterxml.jackson.core/jackson-databind 2.13.4 com/fasterxml/jackson/databind/ObjectMapper#readValue().`
 *   `scip-typescript npm axios 1.6.0 src/index.d.ts/Axios#get().`
 */
export function parseScipSymbolDescriptor(scipSymbol) {
  const raw = String(scipSymbol || '').trim();
  if (!raw || raw.startsWith('local ')) {
    return {
      raw,
      isLocal: true,
      isExternal: false,
      scheme: 'local',
      manager: null,
      packageKey: null,
      version: null,
      libraryClass: null,
      libraryMethod: raw || 'local',
      fqcn: raw || 'local'
    };
  }
  const parts = raw.split(/\s+/);
  if (parts.length < 5) {
    const cleanName = raw.replace(/[#.()]+$/g, '');
    const segs = cleanName.split(/[./#]/).filter(Boolean);
    return {
      raw,
      isLocal: false,
      isExternal: false,
      scheme: parts[0] || 'scip',
      manager: parts[1] || null,
      packageKey: parts[2] || null,
      version: parts[3] || null,
      libraryClass: segs.slice(0, -1).join('.') || cleanName,
      libraryMethod: segs[segs.length - 1] || cleanName,
      fqcn: cleanName
    };
  }
  const [scheme, manager, pkgRaw, version, ...descParts] = parts;
  const descriptor = descParts.join(' ');
  const packageKey = manager === 'maven' ? pkgRaw.replace('/', ':') : pkgRaw;
  const isExternal = Boolean(pkgRaw && pkgRaw !== '.' && version && version !== '.');
  // Parse Java/TS/Python/Go descriptors like `com/pkg/Class#method().` or `pkg/func().`
  const hashIdx = descriptor.lastIndexOf('#');
  let libraryClass = '';
  let libraryMethod = '';
  if (hashIdx >= 0) {
    libraryClass = descriptor.slice(0, hashIdx).replace(/\//g, '.').replace(/^\.+|\.+$/g, '');
    libraryMethod = descriptor.slice(hashIdx + 1).replace(/\([^)]*\)\.?$/, '').replace(/[.#:`]+$/g, '') || '<ref>';
  } else {
    const cleanDesc = descriptor.replace(/\([^)]*\)\.?$/, '').replace(/[.#:`]+$/g, '');
    const segs = cleanDesc.split('/').filter(Boolean);
    libraryMethod = segs[segs.length - 1] || cleanDesc || '<ref>';
    libraryClass = segs.slice(0, -1).join('.') || packageKey;
  }
  const fqcn = libraryClass && libraryMethod && libraryMethod !== '<ref>' ? `${libraryClass}.${libraryMethod}` : libraryClass || libraryMethod;
  return {
    raw,
    isLocal: false,
    isExternal,
    scheme,
    manager,
    packageKey,
    version: version === '.' ? null : version,
    libraryClass,
    libraryMethod,
    fqcn
  };
}

/**
 * Compiler-Exact SCIP (SCIP Code Intelligence Protocol) Graph Importer (v6.0-C).
 * Hydrates `.foss-remediator/code-graph.sqlite` (`code_files`, `code_symbols`, `code_edges`,
 * `library_call_sites`, and `code_graph_fts`) directly from SCIP JSON produced by
 * `scip-java`, `scip-typescript`, `scip-python`, `scip-go`, or `scip-dotnet`.
 */
export function importScipJsonToCodeGraph(repoDir, scipInput, { ecosystem = 'unknown' } = {}) {
  const absRoot = path.resolve(repoDir);
  let scipData = scipInput;
  if (typeof scipInput === 'string') {
    const trimmed = scipInput.trim();
    if (trimmed.startsWith('{')) {
      scipData = JSON.parse(trimmed);
    } else if (fs.existsSync(path.resolve(scipInput))) {
      scipData = JSON.parse(fs.readFileSync(path.resolve(scipInput), 'utf8'));
    } else {
      throw new Error(`SCIP input is neither valid JSON nor an existing file path: ${scipInput}`);
    }
  }
  if (!scipData || !Array.isArray(scipData.documents)) {
    throw new Error('Invalid SCIP JSON payload: expected an object with a `documents` array.');
  }

  const dbPath = getCodeGraphDbPath(absRoot);
  fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  const db = new DatabaseSync(dbPath);
  try {
    initCodeGraphSchema(db);

    const scipTool =
      scipData.metadata?.tool_info?.name ||
      scipData.metadata?.toolInfo?.name ||
      'scip-indexer';

    const selectFileStmt = db.prepare('SELECT file_id FROM code_files WHERE rel_path = ?');
    const insertFileStmt = db.prepare(
      `INSERT INTO code_files (rel_path, ext, role, sha256, mtime_ms, file_size, line_count, module_or_pkg)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
    );
    const insertSymStmt = db.prepare(
      `INSERT INTO code_symbols (file_id, parent_symbol_id, kind, name, fqcn, signature, return_type, endpoint, start_line, end_line, annotations_json, body_excerpt)
       VALUES (?, NULL, ?, ?, ?, ?, NULL, NULL, ?, ?, ?, ?)`
    );
    const insertLcsStmt = db.prepare(
      `INSERT INTO library_call_sites (
         file_id, enclosing_symbol_id, package_hint, receiver_expr, receiver_type,
         library_class, library_method, arg_arity, args_json, option_keys_json,
         option_keys_hash, return_binding, return_usage_json, caught_exceptions_json,
         branch_guards_json, risk_flags_json, line, end_line, exact_call_text
       ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, '[]', '[]', 'scip', NULL, '{}', '[]', '[]', ?, ?, ?, ?)`
    );
    const insertEdgeStmt = db.prepare(
      `INSERT INTO code_edges (src_symbol_id, dst_symbol_id, edge_type, line, metadata_json)
       VALUES (?, ?, ?, ?, ?)`
    );
    const insertFtsStmt = db.prepare(
      `INSERT INTO code_graph_fts (entity_type, rel_path, fqcn, library_method, content_text)
       VALUES (?, ?, ?, ?, ?)`
    );

    let importedFiles = 0;
    let importedSymbols = 0;
    let importedCallSites = 0;
    let importedEdges = 0;

    // Pass 1: Files & Definitions (so cross-file references can resolve target symbol_ids!)
    const defSymbolMap = new Map(); // scipSymbolString -> { symbolId, fileId, fqcn }
    const docRecords = [];

    db.exec('BEGIN IMMEDIATE;');
    try {
      for (const doc of scipData.documents) {
        const rawRel = doc.relative_path || doc.relativePath || '';
        if (!rawRel) continue;
        const rel = normalizeRelPath(rawRel);
        const absFile = path.resolve(absRoot, rel);
        let fileLines = [];
        let content = '';
        let mtimeMs = Date.now();
        let fileSize = 0;
        if (fs.existsSync(absFile)) {
          content = fs.readFileSync(absFile, 'utf8');
          fileLines = content.split(/\r?\n/);
          const st = fs.statSync(absFile);
          mtimeMs = st.mtimeMs;
          fileSize = st.size;
        }
        const ext = path.extname(rel).toLowerCase() || `.${String(doc.language || 'txt').toLowerCase()}`;
        const role = classifyFileRole(rel, content, null);
        let fileRow = selectFileStmt.get(rel);
        let fileId;
        if (fileRow) {
          fileId = fileRow.file_id;
        } else {
          const info = insertFileStmt.run(
            rel,
            ext,
            role,
            sha256(content || rel),
            mtimeMs,
            fileSize,
            fileLines.length || 1,
            doc.language || ecosystem
          );
          fileId = Number(info.lastInsertRowid);
          importedFiles++;
        }

        // Index symbol metadata map inside this doc (signature_documentation, display_name)
        const symMetaByName = new Map();
        for (const s of doc.symbols || []) {
          if (s?.symbol) symMetaByName.set(s.symbol, s);
        }

        const localDefs = [];
        for (const occ of doc.occurrences || []) {
          const roles = Number(occ.symbol_roles ?? occ.symbolRoles ?? 0);
          const isDef = (roles & 1) === 1; // SCIP SymbolRole.Definition = 0x1
          if (!isDef || !occ.symbol) continue;
          const parsed = parseScipSymbolDescriptor(occ.symbol);
          const range = Array.isArray(occ.range) ? occ.range : [0, 0, 0];
          const startLine = Number(range[0] || 0) + 1;
          const endLine = range.length >= 4 ? Number(range[2] || range[0]) + 1 : startLine;
          const meta = symMetaByName.get(occ.symbol);
          const sigText =
            meta?.signature_documentation?.text ||
            meta?.signatureDocumentation?.text ||
            meta?.display_name ||
            parsed.fqcn;
          const kind = occ.symbol.endsWith('().') ? 'method' : occ.symbol.endsWith('#') ? 'class' : 'symbol';
          const info = insertSymStmt.run(
            fileId,
            kind,
            parsed.libraryMethod || parsed.fqcn,
            parsed.fqcn,
            String(sigText).slice(0, 240),
            startLine,
            Math.max(startLine, endLine),
            JSON.stringify(['SCIP_COMPILER_EXACT']),
            fileLines[startLine - 1] ? fileLines[startLine - 1].trim().slice(0, 240) : String(sigText).slice(0, 240)
          );
          const symbolId = Number(info.lastInsertRowid);
          importedSymbols++;
          const defEntry = { symbolId, fileId, fqcn: parsed.fqcn, startLine, endLine: Math.max(startLine, endLine) };
          defSymbolMap.set(occ.symbol, defEntry);
          localDefs.push(defEntry);
          insertFtsStmt.run('scip_symbol', rel, parsed.fqcn, parsed.libraryMethod || '', String(sigText).slice(0, 240));
        }

        docRecords.push({ doc, rel, fileId, fileLines, localDefs });
      }

      // Pass 2: References -> `library_call_sites` (external deps) & `code_edges` (intra-repo)
      for (const { doc, rel, fileId, fileLines, localDefs } of docRecords) {
        // Sort local definitions by startLine ascending for enclosing-symbol lookup
        localDefs.sort((a, b) => a.startLine - b.startLine);
        const findEnclosingDef = (lineNo) => {
          let best = null;
          for (const d of localDefs) {
            if (d.startLine <= lineNo) best = d;
            else break;
          }
          return best;
        };

        for (const occ of doc.occurrences || []) {
          const roles = Number(occ.symbol_roles ?? occ.symbolRoles ?? 0);
          const isDef = (roles & 1) === 1;
          if (isDef || !occ.symbol) continue;
          const range = Array.isArray(occ.range) ? occ.range : [0, 0, 0];
          const lineNo = Number(range[0] || 0) + 1;
          const endLine = range.length >= 4 ? Number(range[2] || range[0]) + 1 : lineNo;
          const enclosing = findEnclosingDef(lineNo);

          // Intra-repo symbol edge
          const targetDef = defSymbolMap.get(occ.symbol);
          if (targetDef && enclosing && enclosing.symbolId !== targetDef.symbolId) {
            insertEdgeStmt.run(
              enclosing.symbolId,
              targetDef.symbolId,
              'SCIP_REFERENCES',
              lineNo,
              JSON.stringify({ source: 'scip', tool: scipTool })
            );
            importedEdges++;
            continue;
          }

          // External dependency symbol reference -> compiler-exact `library_call_sites`!
          const parsed = parseScipSymbolDescriptor(occ.symbol);
          if (parsed.isExternal && parsed.packageKey) {
            const lineText = fileLines[lineNo - 1] ? fileLines[lineNo - 1].trim() : `${parsed.libraryClass}.${parsed.libraryMethod}()`;
            insertLcsStmt.run(
              fileId,
              enclosing?.symbolId ?? null,
              parsed.packageKey,
              parsed.libraryClass || null,
              parsed.libraryClass || null,
              parsed.libraryClass || parsed.packageKey,
              parsed.libraryMethod || '<ref>',
              JSON.stringify(['SCIP_COMPILER_EXACT']),
              lineNo,
              Math.max(lineNo, endLine),
              lineText.slice(0, 260)
            );
            importedCallSites++;
            insertFtsStmt.run(
              'scip_call_site',
              rel,
              enclosing?.fqcn || parsed.fqcn,
              parsed.libraryMethod || '',
              `${parsed.packageKey} ${parsed.libraryClass}.${parsed.libraryMethod} ${lineText}`.slice(0, 300)
            );
          }
        }
      }

      db.prepare(`INSERT OR REPLACE INTO code_meta (key, value) VALUES ('scip_imported_at', ?)`).run(new Date().toISOString());
      db.prepare(`INSERT OR REPLACE INTO code_meta (key, value) VALUES ('scip_tool', ?)`).run(scipTool);
      db.exec('COMMIT;');
    } catch (err) {
      try {
        db.exec('ROLLBACK;');
      } catch {
        // ignore
      }
      throw err;
    }

    return {
      dbPath,
      scipTool,
      importedFiles,
      importedSymbols,
      importedCallSites,
      importedEdges
    };
  } finally {
    db.close();
  }
}

// ============================================================================
// Non-Blocking Worker-Threads Pool for `code-graph.sqlite` Generation
// Offloads synchronous filesystem walks, comment stripping, regex parsing, and
// SQLite writes off the main orchestrator event loop so large repos NEVER freeze
// heartbeat timers or trigger false timeouts on sibling workers.
// ============================================================================

const CODE_GRAPH_WORKER_URL = new URL('./code-graph-worker.mjs', import.meta.url);
const _codeGraphWorkers = []; // Array<{ worker: Worker, busy: boolean, currentJob: object|null }>
const _codeGraphQueue = []; // Array<{ id, repoDir, ecosystem, profile, resolve, reject }>
const _codeGraphInFlight = new Map(); // `${absRoot}::${ecosystem}` -> Promise
let _codeGraphJobSeq = 1;
let _codeGraphPoolStats = {
  totalJobs: 0,
  workerJobs: 0,
  syncFallbacks: 0,
  coalescedHits: 0,
  workerRestarts: 0
};

let _codeGraphDynamicPoolLimit = null;

function resolveCodeGraphPoolSize() {
  if (_codeGraphDynamicPoolLimit != null) return _codeGraphDynamicPoolLimit;
  const envVal = Number(process.env.FOSS_CODE_GRAPH_WORKERS || 0);
  if (Number.isFinite(envVal) && envVal >= 1) return Math.min(8, Math.floor(envVal));
  const cpuCount = os.cpus()?.length || 2;
  return Math.max(1, Math.min(4, Math.floor(cpuCount / 2) || 1));
}

export function setCodeGraphWorkerPoolLimit(nextLimit) {
  if (nextLimit == null) {
    _codeGraphDynamicPoolLimit = null;
    drainCodeGraphQueue();
    return resolveCodeGraphPoolSize();
  }
  const n = Number(nextLimit);
  if (!Number.isFinite(n)) return resolveCodeGraphPoolSize();
  const cpuCap = Math.max(1, Math.min(8, (os.cpus()?.length || 2) - 1 || 1));
  _codeGraphDynamicPoolLimit = Math.max(1, Math.min(cpuCap, Math.floor(n)));
  drainCodeGraphQueue();
  return _codeGraphDynamicPoolLimit;
}

function drainCodeGraphQueue() {
  if (_codeGraphQueue.length > 1) {
    // Priority-ordered code-graph queue: CRITICAL_BOM & active Canaries preempt background pre-warm jobs!
    _codeGraphQueue.sort((a, b) => (b.priority || 0) - (a.priority || 0) || a.id - b.id);
  }
  const maxPool = resolveCodeGraphPoolSize();
  while (_codeGraphQueue.length > 0) {
    const busyCount = _codeGraphWorkers.filter((w) => w.busy).length;
    if (busyCount >= maxPool) return;
    let slot = _codeGraphWorkers.find((w) => !w.busy);
    if (!slot) {
      if (_codeGraphWorkers.length < maxPool) {
        slot = spawnCodeGraphWorker();
      } else {
        return;
      }
    }
    const job = _codeGraphQueue.shift();
    if (!job) return;
    slot.busy = true;
    slot.currentJob = job;
    try {
      slot.worker.ref();
    } catch {
      // ignore if already terminated
    }
    try {
      slot.worker.postMessage({
        id: job.id,
        repoDir: job.repoDir,
        ecosystem: job.ecosystem,
        profile: job.profile
      });
    } catch {
      // Non-cloneable profile or worker already closing: gracefully run sync fallback
      slot.busy = false;
      slot.currentJob = null;
      try {
        slot.worker.unref();
      } catch {
        // ignore
      }
      _codeGraphPoolStats.syncFallbacks += 1;
      try {
        const res = buildCodeGraphSqlite(job.repoDir, { ecosystem: job.ecosystem, profile: job.profile });
        job.resolve({ ...res, executedInWorker: false });
      } catch (syncErr) {
        job.reject(syncErr);
      }
      continue;
    }
  }
}

function spawnCodeGraphWorker() {
  const worker = new Worker(CODE_GRAPH_WORKER_URL, { type: 'module' });
  const slot = { worker, busy: false, currentJob: null };
  _codeGraphWorkers.push(slot);

  worker.on('message', (msg) => {
    const job = slot.currentJob;
    slot.busy = false;
    slot.currentJob = null;
    if (_codeGraphQueue.length === 0) {
      try {
        worker.unref();
      } catch {
        // ignore
      }
    }
    if (job) {
      if (msg?.ok) {
        _codeGraphPoolStats.workerJobs += 1;
        job.resolve(msg.result);
      } else {
        job.reject(new Error(msg?.error || 'Code-graph worker execution failed'));
      }
    }
    drainCodeGraphQueue();
  });

  const handleWorkerTermination = (err) => {
    const idx = _codeGraphWorkers.indexOf(slot);
    if (idx !== -1) _codeGraphWorkers.splice(idx, 1);
    const job = slot.currentJob;
    slot.busy = false;
    slot.currentJob = null;
    if (job) {
      _codeGraphPoolStats.workerRestarts += 1;
      // Graceful fallback to inline build if worker crashed mid-job so remediation never loses evidence
      try {
        _codeGraphPoolStats.syncFallbacks += 1;
        const res = buildCodeGraphSqlite(job.repoDir, { ecosystem: job.ecosystem, profile: job.profile });
        job.resolve({ ...res, executedInWorker: false });
      } catch (syncErr) {
        job.reject(err || syncErr);
      }
    }
    drainCodeGraphQueue();
  };

  worker.on('error', handleWorkerTermination);
  worker.on('exit', (code) => {
    if (slot.currentJob && code !== 0) {
      handleWorkerTermination(new Error(`Code-graph worker exited with code ${code}`));
    } else {
      const idx = _codeGraphWorkers.indexOf(slot);
      if (idx !== -1) _codeGraphWorkers.splice(idx, 1);
    }
  });

  worker.unref();
  return slot;
}

/**
 * Offloads `buildCodeGraphSqlite()` onto a bounded, idle-unref'd `worker_threads` pool with
 * per-repo single-flight Promise coalescing. Eliminates event-loop blocking on large monorepos
 * while gracefully falling back inline when `parserHook` (non-cloneable) is provided or inside a worker.
 */
export function buildCodeGraphSqliteAsync(
  repoDir,
  { ecosystem = 'unknown', profile = null, parserHook = null, forceSync = false, priority = 0 } = {}
) {
  const absRoot = path.resolve(repoDir);
  const flightKey = `${absRoot}::${ecosystem || 'unknown'}`;
  _codeGraphPoolStats.totalJobs += 1;

  if (_codeGraphInFlight.has(flightKey)) {
    _codeGraphPoolStats.coalescedHits += 1;
    return _codeGraphInFlight.get(flightKey);
  }

  // Fallback inline when already inside a worker, when a non-cloneable parserHook function is passed,
  // or when explicitly disabled via env/flag.
  if (
    forceSync ||
    !isMainThread ||
    typeof parserHook === 'function' ||
    process.env.FOSS_DISABLE_CODE_GRAPH_WORKER === 'true'
  ) {
    _codeGraphPoolStats.syncFallbacks += 1;
    const p = Promise.resolve().then(() => ({
      ...buildCodeGraphSqlite(absRoot, { ecosystem, profile, parserHook }),
      executedInWorker: false
    }));
    _codeGraphInFlight.set(flightKey, p);
    return p.finally(() => _codeGraphInFlight.delete(flightKey));
  }

  // Strip any non-cloneable fields if profile object contains methods/RegExp wrappers
  let cloneableProfile = null;
  if (profile && typeof profile === 'object') {
    try {
      cloneableProfile = JSON.parse(JSON.stringify(profile));
    } catch {
      cloneableProfile = null;
    }
  }

  const promise = new Promise((resolve, reject) => {
    _codeGraphQueue.push({
      id: _codeGraphJobSeq++,
      priority: Number(priority) || 0,
      repoDir: absRoot,
      ecosystem: ecosystem || 'unknown',
      profile: cloneableProfile,
      resolve,
      reject
    });
    drainCodeGraphQueue();
  });

  _codeGraphInFlight.set(flightKey, promise);
  return promise.finally(() => _codeGraphInFlight.delete(flightKey));
}

export function getCodeGraphWorkerPoolStats() {
  return {
    ..._codeGraphPoolStats,
    activeWorkers: _codeGraphWorkers.length,
    busyWorkers: _codeGraphWorkers.filter((w) => w.busy).length,
    queuedJobs: _codeGraphQueue.length,
    maxWorkers: resolveCodeGraphPoolSize()
  };
}

export async function shutdownCodeGraphWorkerPool() {
  const toTerminate = _codeGraphWorkers.splice(0, _codeGraphWorkers.length);
  await Promise.allSettled(toTerminate.map((slot) => slot.worker.terminate()));
}
