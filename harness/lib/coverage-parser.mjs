import fs from 'node:fs';
import path from 'node:path';
import { normalizeRelPath } from './state-machine.mjs';

/**
 * Zero-dependency Native Execution Coverage Parser (JaCoCo XML, LCOV, Istanbul/c8 JSON,
 * Coverage.py JSON, Cobertura XML).
 * Maps real line & branch execution counts directly onto `code-graph.sqlite` call sites so
 * confidence gates and developer reports prove affected lines actually executed during CI tests!
 */

const DEFAULT_COVERAGE_CANDIDATES = [
  { format: 'jacoco-xml', relPath: 'target/site/jacoco/jacoco.xml' },
  { format: 'jacoco-xml', relPath: 'build/reports/jacoco/test/jacocoTestReport.xml' },
  { format: 'lcov', relPath: 'coverage/lcov.info' },
  { format: 'lcov', relPath: 'lcov.info' },
  { format: 'istanbul-json', relPath: 'coverage/coverage-final.json' },
  { format: 'coverage-py-json', relPath: 'coverage.json' },
  { format: 'cobertura-xml', relPath: 'coverage.xml' },
  { format: 'cobertura-xml', relPath: 'coverage/cobertura-coverage.xml' },
  { format: 'cobertura-xml', relPath: 'TestResults/coverage.cobertura.xml' }
];

function normLookupKey(filePath) {
  return normalizeRelPath(String(filePath || '')).replace(/^\/+/, '').toLowerCase();
}

function addLineEntry(fileMap, rawPath, lineNum, hits, branchCovered = 0, branchMissed = 0) {
  const key = normLookupKey(rawPath);
  if (!key || !Number.isFinite(lineNum) || lineNum <= 0) return;
  let rec = fileMap.get(key);
  if (!rec) {
    rec = { file: normalizeRelPath(rawPath), lines: new Map() };
    fileMap.set(key, rec);
  }
  const prev = rec.lines.get(lineNum) || { hits: 0, branchCovered: 0, branchMissed: 0 };
  rec.lines.set(lineNum, {
    hits: Math.max(prev.hits, Number(hits) || 0),
    branchCovered: Math.max(prev.branchCovered, Number(branchCovered) || 0),
    branchMissed: Math.max(prev.branchMissed, Number(branchMissed) || 0)
  });
}

export function parseJacocoXml(xmlText) {
  const fileMap = new Map();
  const str = String(xmlText || '');
  const pkgRe = /<package\s+[^>]*name="([^"]+)"[^>]*>([\s\S]*?)<\/package>/gi;
  for (const pm of str.matchAll(pkgRe)) {
    const pkgPath = pm[1];
    const pkgBody = pm[2];
    const sfRe = /<sourcefile\s+[^>]*name="([^"]+)"[^>]*>([\s\S]*?)<\/sourcefile>/gi;
    for (const sm of pkgBody.matchAll(sfRe)) {
      const sfPath = `${pkgPath}/${sm[1]}`;
      const sfBody = sm[2];
      for (const lm of sfBody.matchAll(/<line\s+([^>]+?)>/gi)) {
        const attrs = lm[1];
        const nr = Number(attrs.match(/\bnr="(\d+)"/i)?.[1]);
        const ci = Number(attrs.match(/\bci="(\d+)"/i)?.[1] || 0);
        const cb = Number(attrs.match(/\bcb="(\d+)"/i)?.[1] || 0);
        const mb = Number(attrs.match(/\bmb="(\d+)"/i)?.[1] || 0);
        addLineEntry(fileMap, sfPath, nr, ci > 0 ? ci : 0, cb, mb);
      }
    }
  }
  return fileMap;
}

export function parseLcovInfo(lcovText) {
  const fileMap = new Map();
  let curFile = null;
  for (const rawLine of String(lcovText || '').split(/\r?\n/)) {
    const line = rawLine.trim();
    if (line.startsWith('SF:')) {
      curFile = line.slice(3).trim();
    } else if (line.startsWith('DA:') && curFile) {
      const [ln, hits] = line.slice(3).split(',');
      addLineEntry(fileMap, curFile, Number(ln), Number(hits));
    } else if (line.startsWith('BRDA:') && curFile) {
      const parts = line.slice(5).split(',');
      const ln = Number(parts[0]);
      const taken = parts[3] && parts[3] !== '-' ? Number(parts[3]) : 0;
      const key = normLookupKey(curFile);
      const rec = fileMap.get(key);
      if (rec && Number.isFinite(ln)) {
        const prev = rec.lines.get(ln) || { hits: 0, branchCovered: 0, branchMissed: 0 };
        if (taken > 0) prev.branchCovered += 1;
        else prev.branchMissed += 1;
        rec.lines.set(ln, prev);
      }
    } else if (line === 'end_of_record') {
      curFile = null;
    }
  }
  return fileMap;
}

export function parseIstanbulJson(jsonText) {
  const fileMap = new Map();
  let data;
  try {
    data = typeof jsonText === 'string' ? JSON.parse(jsonText) : jsonText;
  } catch {
    return fileMap;
  }
  for (const [fileKey, entry] of Object.entries(data || {})) {
    const fPath = entry?.path || fileKey;
    const stmtMap = entry?.statementMap || {};
    const sCounts = entry?.s || {};
    for (const [id, loc] of Object.entries(stmtMap)) {
      const ln = Number(loc?.start?.line);
      if (Number.isFinite(ln)) addLineEntry(fileMap, fPath, ln, Number(sCounts[id] || 0));
    }
    const branchMap = entry?.branchMap || {};
    const bCounts = entry?.b || {};
    for (const [id, bInfo] of Object.entries(branchMap)) {
      const ln = Number(bInfo?.loc?.start?.line || bInfo?.line);
      const counts = Array.isArray(bCounts[id]) ? bCounts[id] : [];
      const covered = counts.filter((c) => Number(c) > 0).length;
      const missed = counts.filter((c) => Number(c) === 0).length;
      if (Number.isFinite(ln)) addLineEntry(fileMap, fPath, ln, covered > 0 ? 1 : 0, covered, missed);
    }
  }
  return fileMap;
}

export function parseCoveragePyJson(jsonText) {
  const fileMap = new Map();
  let data;
  try {
    data = typeof jsonText === 'string' ? JSON.parse(jsonText) : jsonText;
  } catch {
    return fileMap;
  }
  for (const [fileKey, entry] of Object.entries(data?.files || {})) {
    for (const ln of entry?.executed_lines || []) {
      addLineEntry(fileMap, fileKey, Number(ln), 1);
    }
    for (const ln of entry?.missing_lines || []) {
      addLineEntry(fileMap, fileKey, Number(ln), 0);
    }
    for (const br of entry?.executed_branches || []) {
      const ln = Array.isArray(br) ? Number(br[0]) : Number(br);
      if (Number.isFinite(ln) && ln > 0) addLineEntry(fileMap, fileKey, ln, 1, 1, 0);
    }
    for (const br of entry?.missing_branches || []) {
      const ln = Array.isArray(br) ? Number(br[0]) : Number(br);
      if (Number.isFinite(ln) && ln > 0) addLineEntry(fileMap, fileKey, ln, 0, 0, 1);
    }
  }
  return fileMap;
}

export function parseCoberturaXml(xmlText) {
  const fileMap = new Map();
  const str = String(xmlText || '');
  const classRe = /<class\s+[^>]*filename="([^"]+)"[^>]*>([\s\S]*?)<\/class>/gi;
  for (const cm of str.matchAll(classRe)) {
    const fPath = cm[1];
    const body = cm[2];
    for (const lm of body.matchAll(/<line\s+([^>]+?)>/gi)) {
      const attrs = lm[1];
      const nr = Number(attrs.match(/\bnumber="(\d+)"/i)?.[1]);
      const hits = Number(attrs.match(/\bhits="(\d+)"/i)?.[1] || 0);
      const condCov = attrs.match(/\bcondition-coverage="[^"]*\((\d+)\/(\d+)\)"/i);
      const cb = condCov ? Number(condCov[1]) : 0;
      const mb = condCov ? Math.max(0, Number(condCov[2]) - cb) : 0;
      addLineEntry(fileMap, fPath, nr, hits, cb, mb);
    }
  }
  return fileMap;
}

function lookupFileCoverage(fileMap, repoFileRel) {
  const norm = normLookupKey(repoFileRel);
  if (!norm) return null;
  if (fileMap.has(norm)) return fileMap.get(norm);
  // Match suffix (e.g. JaCoCo `com/hkbank/fx/FeeService.java` matching `src/main/java/com/hkbank/fx/FeeService.java`)
  for (const [k, rec] of fileMap.entries()) {
    if (norm.endsWith(`/${k}`) || k.endsWith(`/${norm}`) || norm === k) {
      return rec;
    }
  }
  return null;
}

/**
 * Discovers any native execution coverage artifact in `repoDir` (or uses explicit `coveragePath`)
 * and maps real line/branch execution hits directly onto each call site in `callSiteGraph`.
 */
export function inspectCallSiteCoverage(repoDir, callSiteGraph = [], { coveragePath = null, format = null } = {}) {
  const absRoot = path.resolve(repoDir || process.cwd());
  let resolvedPath = null;
  let detectedFormat = format || null;

  if (coveragePath) {
    const p = path.isAbsolute(coveragePath) ? coveragePath : path.resolve(absRoot, coveragePath);
    if (fs.existsSync(p) && fs.statSync(p).isFile()) {
      resolvedPath = p;
      if (!detectedFormat) {
        if (/jacoco/i.test(p)) detectedFormat = 'jacoco-xml';
        else if (/lcov/i.test(p)) detectedFormat = 'lcov';
        else if (/coverage-final\.json$/i.test(p)) detectedFormat = 'istanbul-json';
        else if (/\.json$/i.test(p)) detectedFormat = 'coverage-py-json';
        else detectedFormat = 'cobertura-xml';
      }
    }
  } else {
    for (const cand of DEFAULT_COVERAGE_CANDIDATES) {
      const p = path.join(absRoot, cand.relPath);
      if (fs.existsSync(p) && fs.statSync(p).isFile()) {
        resolvedPath = p;
        detectedFormat = cand.format;
        break;
      }
    }
  }

  if (!resolvedPath) {
    return {
      available: false,
      format: null,
      reportPath: null,
      callSitesTotal: (callSiteGraph || []).length,
      callSitesExecuted: 0,
      callSiteLineCoveragePct: null,
      branchCoveredTotal: 0,
      branchMissedTotal: 0,
      branchCoveragePct: null,
      perSiteCoverage: []
    };
  }

  const rawText = fs.readFileSync(resolvedPath, 'utf8');
  let fileMap;
  if (detectedFormat === 'jacoco-xml') fileMap = parseJacocoXml(rawText);
  else if (detectedFormat === 'lcov') fileMap = parseLcovInfo(rawText);
  else if (detectedFormat === 'istanbul-json') fileMap = parseIstanbulJson(rawText);
  else if (detectedFormat === 'coverage-py-json') fileMap = parseCoveragePyJson(rawText);
  else fileMap = parseCoberturaXml(rawText);

  const perSiteCoverage = [];
  let executedCount = 0;
  let branchCoveredTotal = 0;
  let branchMissedTotal = 0;

  for (const site of callSiteGraph || []) {
    const rel = normalizeRelPath(site.file || site.filePath || '');
    const lineNum = Number(site.line || site.lineStart || 0);
    const rec = lookupFileCoverage(fileMap, rel);

    // Check exact line, plus +/-1 neighbor line (for multi-line Java/TS/Python expressions where bytecode maps to next/prev line)
    let hitInfo = null;
    if (rec && lineNum > 0) {
      hitInfo = rec.lines.get(lineNum) || rec.lines.get(lineNum + 1) || rec.lines.get(lineNum - 1) || null;
    }
    const lineHits = hitInfo?.hits ?? 0;
    const executed = lineHits > 0;
    const branchCovered = hitInfo?.branchCovered ?? 0;
    const branchMissed = hitInfo?.branchMissed ?? 0;
    if (executed) executedCount += 1;
    branchCoveredTotal += branchCovered;
    branchMissedTotal += branchMissed;

    perSiteCoverage.push({
      file: rel,
      line: lineNum,
      enclosingMethod: site.enclosingMethod?.fqcn || site.enclosingMethod?.name || rel,
      libraryCall: site.invocation?.libraryClass
        ? `${site.invocation.libraryClass}.${site.invocation.libraryMethod || ''}`
        : site.libraryCall || null,
      lineHits,
      executed,
      branchCovered,
      branchMissed,
      matchedInCoverageReport: Boolean(rec)
    });
  }

  const totalSites = perSiteCoverage.length;
  const callSiteLineCoveragePct = totalSites > 0 ? Math.round((executedCount / totalSites) * 100) : null;
  const totalBranches = branchCoveredTotal + branchMissedTotal;
  const branchCoveragePct = totalBranches > 0 ? Math.round((branchCoveredTotal / totalBranches) * 100) : null;

  return {
    available: true,
    format: detectedFormat,
    reportPath: normalizeRelPath(path.relative(absRoot, resolvedPath)),
    filesInReport: fileMap.size,
    callSitesTotal: totalSites,
    callSitesExecuted: executedCount,
    callSiteLineCoveragePct,
    branchCoveredTotal,
    branchMissedTotal,
    branchCoveragePct,
    perSiteCoverage
  };
}
