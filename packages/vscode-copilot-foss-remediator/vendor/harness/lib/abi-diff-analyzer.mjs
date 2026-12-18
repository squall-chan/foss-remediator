/**
 * 0-Token Binary / ABI Compatibility Differ Intersected with `code-graph.sqlite` (Wave v6.0-B)
 *
 * Inspired by japicmp / Revapi / Roseau (Java), Griffe (Python), golang apidiff (Go),
 * cargo-semver-checks (Rust), and TypeScript `.d.ts` diffing:
 *   - Computes exact deterministic removed/changed public API symbols between installed
 *     and target library artifacts at 0 LLM tokens.
 *   - Intersects those breaking deltas directly against this repo's actual
 *     `library_call_sites` in `.foss-remediator/code-graph.sqlite`:
 *       (a) Empty intersection -> `zeroBreakingImpactProven: true` (high confidence upgrade!)
 *       (b) Non-empty intersection on Track C -> `preemptiveTrackDEscalation: true` BEFORE
 *           wasting a 2-minute Maven/Vitest build!
 */
import fs from 'node:fs';
import path from 'node:path';
import { spawnAsync } from './exec-async.mjs';

export const ABI_CHANGE_KINDS = Object.freeze({
  REMOVED_CLASS: 'REMOVED_CLASS',
  REMOVED_METHOD: 'REMOVED_METHOD',
  METHOD_SIGNATURE_CHANGED: 'METHOD_SIGNATURE_CHANGED',
  RETURN_TYPE_CHANGED: 'RETURN_TYPE_CHANGED',
  SUPERCLASS_CHANGED: 'SUPERCLASS_CHANGED',
  ADDED_METHOD: 'ADDED_METHOD'
});

function normalizeSig(sig) {
  return String(sig || '').replace(/\s+/g, ' ').trim();
}

/**
 * Parses `javap -public` stdout into a structured class -> { superclass, methods: Map<name, Set<sig>> } map.
 */
export function parseJavapPublicOutput(javapText = '') {
  const classes = new Map();
  let currentClass = null;

  for (const rawLine of String(javapText || '').split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('Compiled from') || line === '}') continue;

    const clsMatch = line.match(
      /^(?:public\s+)?(?:abstract\s+|final\s+)?(?:class|interface|enum)\s+([A-Za-z0-9_.$]+)(?:<[^>]+>)?(?:\s+extends\s+([A-Za-z0-9_.$]+))?/
    );
    if (clsMatch && line.endsWith('{')) {
      const fqcn = clsMatch[1];
      currentClass = {
        fqcn,
        superclass: clsMatch[2] || null,
        methods: new Map()
      };
      classes.set(fqcn, currentClass);
      continue;
    }

    if (!currentClass) continue;
    // Constructor: `public org.yaml.snakeyaml.constructor.Constructor(org.yaml.snakeyaml.LoaderOptions);`
    const ctorShort = currentClass.fqcn.split('.').pop();
    const ctorRe = new RegExp(`^(?:public|protected)\\s+(?:${currentClass.fqcn.replace(/\./g, '\\.')}|${ctorShort})\\s*\\(([^)]*)\\)`);
    const ctorM = line.match(ctorRe);
    if (ctorM) {
      const name = '<init>';
      const sig = `(${normalizeSig(ctorM[1])})`;
      if (!currentClass.methods.has(name)) currentClass.methods.set(name, new Set());
      currentClass.methods.get(name).add(sig);
      continue;
    }

    // Method: `public java.lang.Object load(java.lang.String);`
    const methM = line.match(
      /^(?:public|protected)\s+(?:static\s+|final\s+|abstract\s+|synchronized\s+|default\s+|native\s+)*(?:<[^>]+>\s+)?([A-Za-z0-9_.$[\]<>?,\s]+?)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(([^)]*)\)/
    );
    if (methM) {
      const retType = normalizeSig(methM[1]);
      const methodName = methM[2];
      const params = normalizeSig(methM[3]);
      const sig = `${retType} (${params})`;
      if (!currentClass.methods.has(methodName)) currentClass.methods.set(methodName, new Set());
      currentClass.methods.get(methodName).add(sig);
    }
  }

  return classes;
}

/**
 * Parses TypeScript `.d.ts` declarations into the same normalized class/module signature map.
 */
export function parseDtsApiSignatures(dtsText = '', moduleName = 'module') {
  const classes = new Map();
  const ensure = (name) => {
    if (!classes.has(name)) classes.set(name, { fqcn: name, superclass: null, methods: new Map() });
    return classes.get(name);
  };
  let activeClass = null;

  for (const rawLine of String(dtsText || '').split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('//') || line.startsWith('*')) continue;
    if (line === '}') {
      activeClass = null;
      continue;
    }
    const clsM = line.match(/^export\s+(?:declare\s+)?(?:abstract\s+)?(?:class|interface)\s+([A-Za-z0-9_$]+)(?:\s+extends\s+([A-Za-z0-9_.$]+))?/);
    if (clsM) {
      activeClass = ensure(clsM[1]);
      activeClass.superclass = clsM[2] || null;
      continue;
    }
    const fnM = line.match(/^export\s+(?:declare\s+)?function\s+([A-Za-z0-9_$]+)\s*(?:<[^>]+>)?\s*\(([^)]*)\)\s*:\s*([^;{]+)/);
    if (fnM) {
      const mod = ensure(moduleName);
      const sig = `${normalizeSig(fnM[3])} (${normalizeSig(fnM[2])})`;
      if (!mod.methods.has(fnM[1])) mod.methods.set(fnM[1], new Set());
      mod.methods.get(fnM[1]).add(sig);
      continue;
    }
    if (activeClass) {
      const mM = line.match(/^(?:public\s+|static\s+|readonly\s+)?([A-Za-z0-9_$]+)\s*(?:<[^>]+>)?\s*\(([^)]*)\)\s*:\s*([^;{]+)/);
      if (mM) {
        const sig = `${normalizeSig(mM[3])} (${normalizeSig(mM[2])})`;
        if (!activeClass.methods.has(mM[1])) activeClass.methods.set(mM[1], new Set());
        activeClass.methods.get(mM[1]).add(sig);
      }
    }
  }
  return classes;
}

/**
 * Parses Python public `class` & `def` signatures into the unified signature map.
 */
export function parsePythonApiSignatures(pyText = '', moduleName = 'module') {
  const classes = new Map();
  const ensure = (name) => {
    if (!classes.has(name)) classes.set(name, { fqcn: name, superclass: null, methods: new Map() });
    return classes.get(name);
  };
  let activeClass = null;

  for (const rawLine of String(pyText || '').split(/\r?\n/)) {
    const indent = (rawLine.match(/^(\s*)/)?.[1] || '').length;
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    if (indent === 0 && !line.startsWith('class ')) activeClass = null;

    const clsM = line.match(/^class\s+([A-Za-z0-9_]+)(?:\(([^)]*)\))?\s*:/);
    if (clsM && indent === 0) {
      if (clsM[1].startsWith('_')) { activeClass = null; continue; }
      activeClass = ensure(clsM[1]);
      activeClass.superclass = clsM[2] ? clsM[2].trim() : null;
      continue;
    }
    const defM = line.match(/^(?:async\s+)?def\s+([A-Za-z0-9_]+)\s*\(([^)]*)\)\s*(?:->\s*([^:]+))?\s*:/);
    if (defM) {
      const name = defM[1];
      if (name.startsWith('_') && name !== '__init__') continue;
      const target = indent > 0 && activeClass ? activeClass : ensure(moduleName);
      const ret = defM[3] ? normalizeSig(defM[3]) : 'Any';
      const sig = `${ret} (${normalizeSig(defM[2])})`;
      if (!target.methods.has(name)) target.methods.set(name, new Set());
      target.methods.get(name).add(sig);
    }
  }
  return classes;
}

/**
 * Parses native `golang apidiff` or `cargo-semver-checks` text output directly into ABI breaking records.
 */
export function parseNativeAbiToolOutput(text = '', tool = 'auto') {
  const breakingChanges = [];
  const raw = String(text || '');
  const detectedTool =
    tool !== 'auto'
      ? tool
      : /Incompatible changes:/i.test(raw)
        ? 'go-apidiff'
        : /cargo-semver-checks|FAIL\s+.*semver/i.test(raw)
          ? 'cargo-semver-checks'
          : 'generic';

  if (detectedTool === 'go-apidiff') {
    let inIncompat = false;
    for (const line of raw.split(/\r?\n/)) {
      if (/^Incompatible changes:/i.test(line.trim())) { inIncompat = true; continue; }
      if (/^Compatible changes:/i.test(line.trim())) { inIncompat = false; continue; }
      if (inIncompat && line.trim().startsWith('-')) {
        const detail = line.trim().replace(/^-\s*/, '');
        const symM = detail.match(/^([A-Za-z0-9_.*]+):/);
        breakingChanges.push({
          changeKind: /removed/i.test(detail) ? ABI_CHANGE_KINDS.REMOVED_METHOD : ABI_CHANGE_KINDS.METHOD_SIGNATURE_CHANGED,
          symbol: symM ? symM[1] : detail.slice(0, 60),
          oldSignature: detail,
          newSignatures: []
        });
      }
    }
  } else {
    for (const line of raw.split(/\r?\n/)) {
      const m = line.match(/(?:FAIL|BREAKING|REMOVED)\s+([A-Za-z0-9_.:<>]+)\s*[:\-]?\s*(.*)/i);
      if (m) {
        breakingChanges.push({
          changeKind: /removed/i.test(line) ? ABI_CHANGE_KINDS.REMOVED_METHOD : ABI_CHANGE_KINDS.METHOD_SIGNATURE_CHANGED,
          symbol: m[1],
          oldSignature: m[2] || line.trim(),
          newSignatures: []
        });
      }
    }
  }

  return { analyzed: true, tool: detectedTool, breakingChanges, addedMethods: [] };
}

/**
 * Deterministic 0-token diff between two parsed public API signature maps.
 */
export function diffPublicApiSignatures(oldClasses = new Map(), newClasses = new Map()) {
  const breakingChanges = [];
  const addedMethods = [];

  for (const [fqcn, oldCls] of oldClasses.entries()) {
    const newCls = newClasses.get(fqcn);
    if (!newCls) {
      breakingChanges.push({
        changeKind: ABI_CHANGE_KINDS.REMOVED_CLASS,
        className: fqcn,
        methodName: '*',
        symbol: fqcn,
        oldSignature: `class ${fqcn}`,
        newSignatures: []
      });
      continue;
    }

    if (oldCls.superclass && newCls.superclass && oldCls.superclass !== newCls.superclass) {
      breakingChanges.push({
        changeKind: ABI_CHANGE_KINDS.SUPERCLASS_CHANGED,
        className: fqcn,
        methodName: '<superclass>',
        symbol: fqcn,
        oldSignature: `extends ${oldCls.superclass}`,
        newSignatures: [`extends ${newCls.superclass}`]
      });
    }

    for (const [methodName, oldSigs] of oldCls.methods.entries()) {
      const newSigs = newCls.methods.get(methodName);
      if (!newSigs || newSigs.size === 0) {
        for (const os of oldSigs) {
          breakingChanges.push({
            changeKind: ABI_CHANGE_KINDS.REMOVED_METHOD,
            className: fqcn,
            methodName,
            symbol: `${fqcn}.${methodName}`,
            oldSignature: os,
            newSignatures: []
          });
        }
        continue;
      }

      for (const os of oldSigs) {
        if (!newSigs.has(os)) {
          // Check if params match but return type shifted
          const oldParams = os.match(/\(([^)]*)\)/)?.[1] ?? '';
          const sameParamsDifferentReturn = Array.from(newSigs).some((ns) => (ns.match(/\(([^)]*)\)/)?.[1] ?? '') === oldParams);
          breakingChanges.push({
            changeKind: sameParamsDifferentReturn ? ABI_CHANGE_KINDS.RETURN_TYPE_CHANGED : ABI_CHANGE_KINDS.METHOD_SIGNATURE_CHANGED,
            className: fqcn,
            methodName,
            symbol: `${fqcn}.${methodName}`,
            oldSignature: os,
            newSignatures: Array.from(newSigs)
          });
        }
      }
    }

    for (const [methodName, newSigs] of newCls.methods.entries()) {
      const oldSigs = oldCls.methods.get(methodName);
      for (const ns of newSigs) {
        if (!oldSigs || !oldSigs.has(ns)) {
          addedMethods.push({ className: fqcn, methodName, symbol: `${fqcn}.${methodName}`, signature: ns });
        }
      }
    }
  }

  return {
    analyzed: oldClasses.size > 0 && newClasses.size > 0,
    totalOldClasses: oldClasses.size,
    totalNewClasses: newClasses.size,
    breakingChanges,
    addedMethods
  };
}

/**
 * Optional local JDK `javap -public` extractor for JARs already cached in `~/.m2/repository`.
 */
export async function extractJarSignaturesViaJavap(jarPath, { classNames = [], timeoutMs = 15_000 } = {}) {
  if (!jarPath || !fs.existsSync(jarPath) || !Array.isArray(classNames) || classNames.length === 0) {
    return { available: false, classes: new Map() };
  }
  const res = await spawnAsync('javap', ['-public', '-cp', path.resolve(jarPath), ...classNames.slice(0, 40)], {
    timeoutMs
  });
  if (res.status !== 0 || !res.stdout) {
    return { available: false, classes: new Map(), error: res.stderr || res.error?.message || 'javap unavailable' };
  }
  return { available: true, classes: parseJavapPublicOutput(res.stdout) };
}

/**
 * Intersects 0-token ABI breaking changes directly against the repo's actual
 * `library_call_sites` (`calledMethods` from `.foss-remediator/code-graph.sqlite`).
 * Accepts either `{ abiDiff, calledMethods, currentTrack }` OR positional `(abiDiff, callSites, opts)`.
 */
export function intersectAbiDiffWithCodeGraph(firstArg = {}, positionalCallSites = null, positionalOpts = {}) {
  const isOptionsObj =
    firstArg &&
    typeof firstArg === 'object' &&
    ('abiDiff' in firstArg || 'calledMethods' in firstArg) &&
    positionalCallSites === null;

  const abiDiff = isOptionsObj ? firstArg.abiDiff : firstArg;
  const rawCalls = isOptionsObj ? firstArg.calledMethods || [] : positionalCallSites || [];
  const currentTrack = isOptionsObj
    ? firstArg.currentTrack || 'MINOR_OR_PATCH_UPGRADE'
    : positionalOpts?.currentTrack || 'MINOR_OR_PATCH_UPGRADE';

  const breaking = Array.isArray(abiDiff?.breakingChanges) ? abiDiff.breakingChanges : [];
  const normCalled = Array.from(
    new Set(
      (rawCalls || [])
        .map((m) => {
          if (typeof m === 'string') return m.trim();
          if (m && typeof m === 'object') {
            const cls = String(m.libraryClass || m.className || '').trim();
            const meth = String(m.libraryMethod || m.methodName || '').trim();
            if (cls && meth) return `${cls}.${meth}`;
            return String(m.symbol || meth || cls || '').trim();
          }
          return '';
        })
        .filter(Boolean)
    )
  );
  const impactedCallSites = [];

  for (const brk of breaking) {
    const symLower = String(brk.symbol || '').toLowerCase();
    const clsShort = String(brk.className || '').split('.').pop()?.toLowerCase() || '';
    const methLower = String(brk.methodName || '').toLowerCase();

    const matchedCalls = normCalled.filter((call) => {
      const cLower = call.toLowerCase();
      if (symLower && (cLower === symLower || cLower.endsWith(`.${symLower}`) || symLower.endsWith(`.${cLower}`))) {
        return true;
      }
      if (brk.changeKind === ABI_CHANGE_KINDS.REMOVED_CLASS && clsShort) {
        return cLower.includes(clsShort);
      }
      if (clsShort && methLower && methLower !== '*') {
        return cLower.includes(`${clsShort}.${methLower}`) || (methLower === '<init>' && cLower.includes(`${clsShort}.<init>`));
      }
      return false;
    });

    if (matchedCalls.length > 0) {
      impactedCallSites.push({
        ...brk,
        matchedRepoCalls: matchedCalls
      });
    }
  }

  const analyzed = Boolean(abiDiff?.analyzed);
  const zeroBreakingImpactProven = analyzed && normCalled.length > 0 && impactedCallSites.length === 0;
  const preemptiveTrackDEscalation =
    analyzed && String(currentTrack || '').toUpperCase() === 'MINOR_OR_PATCH_UPGRADE' && impactedCallSites.length > 0;

  return {
    analyzed,
    tokensUsed: 0,
    totalUpstreamBreakingChanges: breaking.length,
    repoCalledMethodsCount: normCalled.length,
    impactedCallSites,
    unimpactedBreaksCount: Math.max(0, breaking.length - impactedCallSites.length),
    zeroBreakingImpactProven,
    preemptiveTrackDEscalation,
    summary: !analyzed
      ? 'ABI diff could not be computed (missing old/new API signatures).'
      : zeroBreakingImpactProven
        ? `0-token ABI proof: ${breaking.length} upstream breaking change(s) exist, but 0 intersect this repo's ${normCalled.length} called method(s).`
        : `0-token ABI diff detected ${impactedCallSites.length} breaking signature change(s) directly affecting this repo's call sites${preemptiveTrackDEscalation ? ' — preemptively escalating Track C -> Track D before build!' : '.'}`
  };
}
