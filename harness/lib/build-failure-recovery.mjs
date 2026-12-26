import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { compactToolOutput } from './aci-logger.mjs';
import { queryCodeGraphBySymbol } from './code-graph-sqlite.mjs';
import { estimateTokensFromText, selectModelForTask } from './inference-router.mjs';
import { detectNexusQuarantine } from './nexus-quarantine.mjs';
import { resolveCohesiveBomFamily } from './maven-bom-resolver.mjs';
import { buildNexusMinorCandidateLadder } from './nexus-registry.mjs';
import { atomicWriteFileSync } from './perf-cache.mjs';
import { queryDependencySlice } from './repo-map.mjs';
import { mapWithConcurrency } from './resilience.mjs';
import { compareVersions, evaluateEolHorizon, parseVersion } from './sca-normalizer.mjs';
import { getStateDir } from './state-machine.mjs';
import { lookupBuildRepairHint, recordBuildErrorRecoveryRecipe } from '../core/intelligence/graph-advisor.mjs';
import { loadRsiRuntimeTuningOverlay } from '../core/intelligence/rsi-overlay-loader.mjs';

export const RECOVERY_ACTIONS = Object.freeze({
  UPGRADE_TO_LATEST_SAFE_MINOR: 'UPGRADE_TO_LATEST_SAFE_MINOR',
  STEP_DOWN_COMPATIBLE_MINOR: 'STEP_DOWN_COMPATIBLE_MINOR',
  ALIGN_COMPANION_OR_TRANSITIVE_MINOR: 'ALIGN_COMPANION_OR_TRANSITIVE_MINOR',
  UNBLOCK_QUARANTINED_TRANSITIVE_MINOR: 'UNBLOCK_QUARANTINED_TRANSITIVE_MINOR',
  ISOLATE_POISON_PILL_KEEP_CLEAN_QUICK_WINS: 'ISOLATE_POISON_PILL_KEEP_CLEAN_QUICK_WINS',
  SURGICAL_CALLSITE_FIX: 'SURGICAL_CALLSITE_FIX',
  STOP_AND_ESCALATE: 'STOP_AND_ESCALATE'
});

export const BUILD_FAILURE_ARCHETYPES = Object.freeze({
  QUARANTINED_ARTIFACT: 'QUARANTINED_ARTIFACT',
  COMPANION_VERSION_SKEW: 'COMPANION_VERSION_SKEW',
  PEER_DEP_CONFLICT: 'PEER_DEP_CONFLICT',
  BINARY_API_INCOMPATIBILITY: 'BINARY_API_INCOMPATIBILITY',
  TEST_BEHAVIOR_REGRESSION: 'TEST_BEHAVIOR_REGRESSION',
  ENV_OR_TOOLCHAIN: 'ENV_OR_TOOLCHAIN',
  UNKNOWN_BUILD_FAILURE: 'UNKNOWN_BUILD_FAILURE'
});

const COMPANION_FAMILY_HINTS = [
  {
    match: /jackson-databind|com\.fasterxml\.jackson/i,
    companions: [
      'com.fasterxml.jackson.core:jackson-core',
      'com.fasterxml.jackson.core:jackson-annotations',
      'com.fasterxml.jackson.core:jackson-databind'
    ]
  },
  {
    match: /io\.netty:netty-/i,
    companions: ['io.netty:netty-common', 'io.netty:netty-buffer', 'io.netty:netty-transport', 'io.netty:netty-codec']
  },
  {
    match: /\b(?:flask|werkzeug|jinja2)\b/i,
    companions: ['werkzeug', 'flask', 'jinja2']
  },
  {
    match: /\b(?:requests|urllib3)\b/i,
    companions: ['urllib3', 'requests']
  },
  {
    match: /\b(?:react|react-dom)\b/i,
    companions: ['react', 'react-dom']
  }
];

const MANIFEST_CANDIDATES = [
  'pom.xml',
  'build.gradle',
  'build.gradle.kts',
  'package.json',
  'package-lock.json',
  'requirements.txt',
  'pyproject.toml',
  'go.mod',
  'Directory.Packages.props'
];

export function captureManifestSnapshot(repoDir, extraRelPaths = [], repoMap = null) {
  const snapshot = new Map();
  const rels = new Set([...MANIFEST_CANDIDATES, ...(extraRelPaths || [])]);
  // Include nested sub-module manifests discovered in repoMap (multi-module Maven/Gradle/npm workspaces)
  if (repoMap && Array.isArray(repoMap.files)) {
    const manifestNameRe = /(?:^|\/)(?:pom\.xml|build\.gradle(?:\.kts)?|package\.json|requirements\.txt|pyproject\.toml|go\.mod|Directory\.Packages\.props)$/i;
    for (const f of repoMap.files) {
      const p = String(f?.path || '').replace(/\\/g, '/');
      if (p && manifestNameRe.test(p)) rels.add(p);
    }
  }
  for (const rel of rels) {
    const abs = path.join(repoDir, rel);
    if (fs.existsSync(abs) && fs.statSync(abs).isFile()) {
      snapshot.set(rel, fs.readFileSync(abs, 'utf8'));
    }
  }
  return snapshot;
}

/**
 * Consolidates multiple CVEs targeting the same `packageKey` into one canonical `PackagePatchUnit`.
 * Prevents duplicate Stage 0B trials, prevents manifest version downgrade races, and shrinks
 * Stage 0C bisection from O(CVEs) to O(log2(uniquePackages)).
 */
export function consolidatePatchUnitsByPackageKey(patchedQuickWins = []) {
  const byPkg = new Map();
  for (const cve of patchedQuickWins || []) {
    const pkgKey = String(cve?.packageKey || '').trim();
    if (!pkgKey || !cve?.targetVersion) continue;
    const normKey = pkgKey.toLowerCase();
    const existing = byPkg.get(normKey);
    if (!existing) {
      byPkg.set(normKey, {
        packageKey: pkgKey,
        normKey,
        targetVersion: cve.targetVersion,
        installedVersion: cve.installedVersion || null,
        minSameMajorFixFloor: cve.minSameMajorFixFloor || cve.minFixedVersion || cve.minFixFloor || null,
        cveIds: [cve.cveId].filter(Boolean),
        cves: [cve]
      });
    } else {
      if (cve.cveId && !existing.cveIds.includes(cve.cveId)) existing.cveIds.push(cve.cveId);
      existing.cves.push(cve);
      if (compareVersions(cve.targetVersion, existing.targetVersion) > 0) {
        existing.targetVersion = cve.targetVersion;
      }
      const floor = cve.minSameMajorFixFloor || cve.minFixedVersion || cve.minFixFloor || null;
      if (floor && (!existing.minSameMajorFixFloor || compareVersions(floor, existing.minSameMajorFixFloor) > 0)) {
        existing.minSameMajorFixFloor = floor;
      }
    }
  }
  return Array.from(byPkg.values());
}

export function restoreManifestSnapshot(repoDir, snapshot) {
  if (!(snapshot instanceof Map)) return;
  for (const [rel, content] of snapshot.entries()) {
    const abs = path.join(repoDir, rel);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content, 'utf8');
  }
}

export function classifyBuildFailureArchetype({ output = '', error = '', ecosystem = null } = {}) {
  const combined = `${error || ''}\n${output || ''}`;
  const quarantine = detectNexusQuarantine({ output, errorMessage: error, ecosystem });
  if (quarantine.quarantined) {
    return {
      archetype: BUILD_FAILURE_ARCHETYPES.QUARANTINED_ARTIFACT,
      quarantine,
      recoverableByMinorSourcing: true
    };
  }
  if (
    /UnsupportedClassVersionError|JAVA_HOME|OutOfMemoryError|ENOSPC|EACCES|node-gyp|command not found|not recognized as an internal/i.test(
      combined
    )
  ) {
    return {
      archetype: BUILD_FAILURE_ARCHETYPES.ENV_OR_TOOLCHAIN,
      quarantine: null,
      recoverableByMinorSourcing: false
    };
  }
  if (
    /NoSuchMethodError|NoClassDefFoundError|IncompatibleClassChangeError|AbstractMethodError|ImportError:\s*cannot import name|ModuleNotFoundError|ClassNotFoundException/i.test(
      combined
    )
  ) {
    return {
      archetype: BUILD_FAILURE_ARCHETYPES.COMPANION_VERSION_SKEW,
      quarantine: null,
      recoverableByMinorSourcing: true
    };
  }
  if (/ERESOLVE|peer\s+dep|ResolutionImpossible|VersionConflict|Could not find artifact|Could not resolve dependencies/i.test(combined)) {
    return {
      archetype: BUILD_FAILURE_ARCHETYPES.PEER_DEP_CONFLICT,
      quarantine: null,
      recoverableByMinorSourcing: true
    };
  }
  if (
    /COMPILATION ERROR|cannot find symbol|method .* cannot be applied|TS2339|TS2345|TS2305|TypeError:.*unexpected keyword argument|SyntaxError/i.test(
      combined
    )
  ) {
    return {
      archetype: BUILD_FAILURE_ARCHETYPES.BINARY_API_INCOMPATIBILITY,
      quarantine: null,
      recoverableByMinorSourcing: true
    };
  }
  if (/Tests run:.*(?:Failures|Errors):\s*[1-9]|AssertionError|AssertionFailedError|FAILED\s+tests\/|FAIL\s+src\//i.test(combined)) {
    return {
      archetype: BUILD_FAILURE_ARCHETYPES.TEST_BEHAVIOR_REGRESSION,
      quarantine: null,
      recoverableByMinorSourcing: true
    };
  }
  return {
    archetype: BUILD_FAILURE_ARCHETYPES.UNKNOWN_BUILD_FAILURE,
    quarantine: null,
    recoverableByMinorSourcing: true
  };
}

export function extractImplicatedPackagesFromBuildError({
  output = '',
  error = '',
  ecosystem = null,
  appliedCves = []
} = {}) {
  const combined = `${error || ''}\n${output || ''}`;
  const found = new Map();

  const addPkg = (packageKey, reason, detectedVersion = null) => {
    const key = String(packageKey || '').trim();
    if (!key) return;
    const norm = key.toLowerCase();
    if (!found.has(norm)) {
      found.set(norm, {
        packageKey: key,
        detectedVersion: detectedVersion || null,
        reasons: [reason]
      });
    } else {
      const existing = found.get(norm);
      if (detectedVersion && !existing.detectedVersion) existing.detectedVersion = detectedVersion;
      if (!existing.reasons.includes(reason)) existing.reasons.push(reason);
    }
  };

  for (const c of appliedCves || []) {
    if (c?.packageKey) {
      addPkg(c.packageKey, `direct-cve:${c.cveId}`, c.targetVersion || c.installedVersion || null);
    }
  }

  // Quarantine artifacts (Maven / npm / pip)
  const q = detectNexusQuarantine({ output, errorMessage: error, ecosystem });
  for (const art of q.quarantinedArtifacts || []) {
    const atIdx = art.lastIndexOf('@');
    if (atIdx > 0) {
      addPkg(art.slice(0, atIdx), 'quarantined-in-build-log', art.slice(atIdx + 1));
    }
  }

  // Maven coordinates in stacktrace/error logs (group:artifact:version or group:artifact:jar:version)
  for (const m of combined.matchAll(
    /\b([a-z0-9_.-]+:[a-z0-9_.-]+)(?::(?:jar|pom|war))?:([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:-[a-z0-9.]+)?)\b/gi
  )) {
    addPkg(m[1], 'maven-coord-in-error', m[2]);
  }

  // npm scoped/unscoped packages in ERESOLVE / Cannot find module
  for (const m of combined.matchAll(/(?:ERESOLVE|peer|Could not resolve|Cannot find module)[^\n]{0,80}?['"`]?((?:@[a-z0-9_.-]+\/)?[a-z0-9_.-]+)@([0-9]+\.[0-9]+\.[0-9]+)?/gi)) {
    if (m[1] && !['node', 'npm', 'peer', 'from', 'the', 'root'].includes(m[1].toLowerCase())) {
      addPkg(m[1], 'npm-error-ref', m[2] || null);
    }
  }

  // Python ImportError / ModuleNotFoundError
  for (const m of combined.matchAll(/(?:cannot import name ['"][^'"]+['"] from|No module named)\s+['"]([a-zA-Z0-9_.-]+)['"]/gi)) {
    const topMod = m[1].split('.')[0].toLowerCase();
    addPkg(topMod, 'python-import-error', null);
  }

  // Companion family inference when skew/incompatibility appears
  const scanText = `${combined}\n${(appliedCves || []).map((c) => c.packageKey || '').join(' ')}`;
  for (const fam of COMPANION_FAMILY_HINTS) {
    if (fam.match.test(scanText)) {
      for (const comp of fam.companions) {
        if (ecosystem?.startsWith('java') && !comp.includes(':')) continue;
        if (!ecosystem?.startsWith('java') && comp.includes(':')) continue;
        addPkg(comp, 'companion-family-hint', null);
      }
    }
  }

  return Array.from(found.values()).slice(0, 12);
}

export function normalizeBuildErrorSignature({ archetype, output = '', error = '', implicatedPackages = [] } = {}) {
  const combined = `${error || ''}\n${output || ''}`;
  const firstMeaningful =
    combined
      .split(/\r?\n/)
      .map((l) => l.trim())
      .find((l) =>
        /(?:NoSuchMethodError|NoClassDefFoundError|IncompatibleClassChangeError|ImportError|ModuleNotFoundError|ERESOLVE|403|quarantin|COMPILATION ERROR|cannot find symbol|Could not resolve|AssertionError|FAILED)/i.test(
          l
        )
      ) || combined.slice(0, 160);

  const normalizedLine = firstMeaningful
    .replace(/[A-Za-z]:\\[^\s:]+/g, '<PATH>')
    .replace(/\/[\w./-]+/g, '<PATH>')
    .replace(/:\d+(?::\d+)?/g, ':<LINE>')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 160);

  const pkgs = (implicatedPackages || [])
    .slice(0, 3)
    .map((p) => p.packageKey)
    .sort()
    .join(',');
  const keyText = `${archetype || 'UNKNOWN'}|${pkgs}|${normalizedLine}`;
  const hash = crypto.createHash('sha256').update(keyText, 'utf8').digest('hex').slice(0, 12);
  return {
    signatureId: `bf-${hash}`,
    queryText: `${archetype || ''} ${pkgs} ${normalizedLine}`.trim(),
    normalizedLine
  };
}

/**
 * Assembles a bounded (<= maxTokens) computational BuildFailurePacket / EscalationPacket containing
 * ONLY verified facts (ACI error digest, closed verified Nexus minor-version menu, enclosing repo-map
 * slices, FTS5 historical repair hints, and hard policy fences) so an inferential build-repair agent
 * lands straight on high-value Turn-1 reasoning without hallucinating versions or bulk-reading repos.
 */
export function buildFailureReasoningPacket({
  repoDir,
  appName = null,
  ecosystem = null,
  buildOutput = '',
  buildError = '',
  buildLogPath = null,
  appliedCves = [],
  nexusResultsByKey = new Map(),
  fts5Hint = null,
  playbook = null,
  repoMap = null,
  minEolMonths = 3,
  referenceDate = null,
  eolCatalog = null,
  attemptHistory = [],
  negativeRepairMemory = [],
  maxTokens = 2500
} = {}) {
  const classification = classifyBuildFailureArchetype({ output: buildOutput, error: buildError, ecosystem });
  const implicatedPackages = extractImplicatedPackagesFromBuildError({
    output: buildOutput,
    error: buildError,
    ecosystem,
    appliedCves
  });
  const signature = normalizeBuildErrorSignature({
    archetype: classification.archetype,
    output: buildOutput,
    error: buildError,
    implicatedPackages
  });

  const logDir = path.join(getStateDir(repoDir), 'logs');
  const aci = compactToolOutput({
    logDir,
    phase: 'build-failure-recovery',
    rawStdout: buildOutput,
    rawStderr: buildError,
    exitCode: 1,
    maxLines: 50
  });

  const cveByPkg = new Map();
  for (const c of appliedCves || []) {
    if (c?.packageKey) cveByPkg.set(c.packageKey.toLowerCase(), c);
  }

  // Closed verified candidate menu from internal Nexus (non-quarantined, EOL-safe, same-major)
  const verifiedCandidateMenu = {};
  for (const imp of implicatedPackages) {
    const keyLower = imp.packageKey.toLowerCase();
    const cve = cveByPkg.get(keyLower) || null;
    const nexusInfo =
      nexusResultsByKey?.get?.(`${ecosystem || ''}::${keyLower}`) ||
      nexusResultsByKey?.get?.(keyLower) ||
      nexusResultsByKey?.get?.(imp.packageKey) ||
      cve?.nexusInfo ||
      null;

    let installedVersion = cve?.installedVersion || imp.detectedVersion || null;
    if (!installedVersion) {
      // For cohesive companion libraries (e.g. jackson-core when CVE was on jackson-databind),
      // infer the major line from the matching sibling CVE so buildNexusMinorCandidateLadder doesn't default to major=0!
      const impFam = resolveCohesiveBomFamily(imp.packageKey);
      const sibling = (appliedCves || []).find((c) => {
        if (!c?.packageKey) return false;
        if (impFam && resolveCohesiveBomFamily(c.packageKey)?.id === impFam.id) return true;
        return COMPANION_FAMILY_HINTS.some(
          (h) =>
            h.match.test(c.packageKey) &&
            h.companions.some((comp) => comp.toLowerCase() === keyLower)
        );
      });
      installedVersion = sibling?.installedVersion || sibling?.targetVersion || null;
    }
    const minSafeVersion = cve?.minSameMajorFixFloor || cve?.minFixedVersion || null;

    if (nexusInfo && Array.isArray(nexusInfo.availableVersions) && nexusInfo.availableVersions.length > 0) {
      const ladder = buildNexusMinorCandidateLadder({
        packageKey: imp.packageKey,
        installedVersion,
        minSafeVersion,
        nexusInfo,
        minEolMonths,
        referenceDate,
        eolCatalog
      });
      verifiedCandidateMenu[imp.packageKey] = {
        installedVersion,
        currentPatchedVersion: cve?.targetVersion || null,
        minSafeFixFloor: minSafeVersion,
        latestSafeMinor: ladder.latestSafeMinor,
        sameMajorCandidateLadder: ladder.versions,
        quarantinedVersions: nexusInfo.quarantinedVersions || [],
        source: nexusInfo.source || 'nexus'
      };
    } else if (Array.isArray(cve?.sameMajorCandidateLadder) && cve.sameMajorCandidateLadder.length > 0) {
      verifiedCandidateMenu[imp.packageKey] = {
        installedVersion,
        currentPatchedVersion: cve.targetVersion || null,
        minSafeFixFloor: minSafeVersion,
        latestSafeMinor: cve.sameMajorCandidateLadder[0],
        sameMajorCandidateLadder: cve.sameMajorCandidateLadder,
        quarantinedVersions: cve.nexusQuarantinedVersions || [],
        source: 'reconciled-ladder'
      };
    }
  }

  // Bounded enclosing-block source slices (from repoMap snippets + SQLite code-graph failing symbol lookup)
  const repoMapSlices = [];
  const seenSliceKeys = new Set();
  const pushSlice = (file, lineRange, snippet) => {
    const f = String(file || '').trim();
    const body = String(snippet || '').trim();
    if (!f || !body) return;
    const key = `${f}:${lineRange || ''}`;
    if (seenSliceKeys.has(key) || repoMapSlices.length >= 4) return;
    seenSliceKeys.add(key);
    repoMapSlices.push({
      file: f,
      lineRange: lineRange || null,
      snippet: body.slice(0, 600)
    });
  };

  if (repoMap && appliedCves.length > 0) {
    const prefixes = Array.from(
      new Set(appliedCves.flatMap((c) => c.importPrefixes || []).filter(Boolean))
    ).slice(0, 6);
    if (prefixes.length > 0) {
      try {
        const sl = queryDependencySlice(repoMap, {
          importPrefixes: prefixes,
          maxTokens: Math.min(800, Math.floor(maxTokens * 0.3))
        });
        for (const item of (sl.snippets || sl.slices || []).slice(0, 3)) {
          const lineRange =
            item.lineRange ||
            (item.startLine ? `${item.startLine}-${item.endLine || item.startLine}` : null);
          pushSlice(item.file, lineRange, item.body || item.snippet);
        }
      } catch {
        // non-fatal
      }
    }
  }

  // Also resolve failing compiler/linker symbols directly from .foss-remediator/code-graph.sqlite
  if (repoDir && fs.existsSync(repoDir) && repoMapSlices.length < 4) {
    const combinedErr = `${buildError || ''}\n${buildOutput || ''}`;
    const failingSyms = new Set();
    for (const m of combinedErr.matchAll(/cannot find symbol[\s\S]{0,80}?(?:method|class|variable|symbol)\s+([A-Za-z0-9_.$]+)/gi)) {
      failingSyms.add(m[1]);
    }
    for (const m of combinedErr.matchAll(/(?:NoSuchMethodError|NoClassDefFoundError|ClassNotFoundException|IncompatibleClassChangeError):\s*['"]?([A-Za-z0-9_.$:/]+)/gi)) {
      failingSyms.add(m[1].replace(/\//g, '.'));
    }
    for (const m of combinedErr.matchAll(/(?:TS2339|TS2345|TS2305)[^\n]*?'([A-Za-z0-9_.$]+)'/g)) {
      failingSyms.add(m[1]);
    }
    for (const sym of Array.from(failingSyms).slice(0, 3)) {
      try {
        const shortSym = sym.split(/[.:]/).pop() || sym;
        const cg = queryCodeGraphBySymbol(repoDir, { query: shortSym, limit: 2, ecosystem });
        for (const hit of [...(cg.exactSymbols || []), ...(cg.ftsMatches || [])].slice(0, 2)) {
          const rel = hit.rel_path || hit.file;
          if (!rel) continue;
          const lr = hit.start_line ? `${hit.start_line}-${hit.end_line || hit.start_line}` : null;
          let body = hit.signature || hit.snippet || '';
          const abs = path.resolve(repoDir, rel);
          if (fs.existsSync(abs) && hit.start_line) {
            const lines = fs.readFileSync(abs, 'utf8').split(/\r?\n/);
            const s = Math.max(0, Number(hit.start_line) - 3);
            const e = Math.min(lines.length, Number(hit.end_line || hit.start_line) + 12);
            body = lines.slice(s, e).join('\n');
          }
          pushSlice(rel, lr, body);
        }
      } catch {
        // non-fatal
      }
    }
  }

  const menuSummaryLines = Object.entries(verifiedCandidateMenu)
    .slice(0, 6)
    .map(
      ([pkg, info]) =>
        `  - ${pkg} (installed=${info.installedVersion || '?'}, patched=${info.currentPatchedVersion || '-'}, floor=${info.minSafeFixFloor || '-'}): verified non-quarantined minors = [${info.sameMajorCandidateLadder.slice(0, 5).join(', ') || 'none'}]`
    );

  const negativeEntries = Array.isArray(negativeRepairMemory) ? negativeRepairMemory.slice(0, 8) : [];
  const testedPackageVersions = Array.from(
    new Set([
      ...negativeEntries
        .filter((n) => n?.packageKey && n?.attemptedVersion)
        .map((n) => `${n.packageKey}@${n.attemptedVersion}`),
      ...(attemptHistory || []).flatMap((a) => {
        const ch = Array.isArray(a?.hypothesis?.changes)
          ? a.hypothesis.changes
          : a?.hypothesis?.packageKey && a?.hypothesis?.targetVersion
            ? [{ packageKey: a.hypothesis.packageKey, targetVersion: a.hypothesis.targetVersion }]
            : [];
        return ch.filter((c) => c?.packageKey && c?.targetVersion).map((c) => `${c.packageKey}@${c.targetVersion}`);
      })
    ])
  );
  const negativeMemoryLines = negativeEntries.map(
    (n) =>
      `  - DO NOT RETRY ${n.attemptedAction || 'ACTION'}${n.packageKey ? ` (${n.packageKey}${n.attemptedVersion ? `@${n.attemptedVersion}` : ''})` : ''} [${n.outcomeType || 'FAILED'}]: ${String(n.rejectionReason || '').slice(0, 120)}`
  );

  // 3-Zone Static-Prefix-First KV-Cache Layout (Wave 3 B-OPT):
  // Zone 1: Immutable Role / Actions / Guardrails / JSON Output Contract (byte-identical across repos)
  // Zone 2: Shared Ecosystem / Archetype / Verified Nexus Candidate Menu / FTS5 Hint
  // Zone 3: Volatile Per-App / Signature / Negative Repair Memory / Error Highlights (at bottom)
  const compactPromptDigest = [
    `[BUILD-FAILURE RECOVERY PACKET — STATIC PREFIX]`,
    `Role: Read-only strategic build-failure recovery planner.`,
    `Allowed Typed Actions: ${Object.values(RECOVERY_ACTIONS).join(' | ')}`,
    `Guardrails: GR-002 (no weakened tests), GR-003 (no -DskipTests), GR-007 (no unapproved major jumps), GR-009 (>=3m EOL), GR-005 (<=5 non-test files).`,
    `Output Contract: Return strict JSON with \`rankedHypotheses\` (1..3 ranked actions, picking ONLY verified non-quarantined Nexus versions, never repeating failed attempts).`,
    `--- SHARED ARCHETYPE & VERIFIED CANDIDATE MENU ---`,
    `Archetype: ${classification.archetype} | Ecosystem: ${ecosystem || 'unknown'} | MinEolMonths: ${minEolMonths}`,
    ...(menuSummaryLines.length > 0
      ? ['Verified Non-Quarantined Minor-Version Menu (Closed — Pick ONLY From Below):', ...menuSummaryLines]
      : ['Verified Minor-Version Menu: none queried (query Nexus before proposing any version)']),
    ...(fts5Hint?.best?.content ? [`Historical Verified FTS5 Hint: ${String(fts5Hint.best.content).slice(0, 220)}`] : []),
    `--- VOLATILE APP FAILURE CONTEXT ---`,
    `App: ${appName || path.basename(repoDir)} | Signature: ${signature.signatureId}`,
    ...(negativeMemoryLines.length > 0 ? ['Negative Repair Memory (DO NOT RETRY):', ...negativeMemoryLines] : []),
    `Top Error Highlights:`,
    ...(aci.errorHighlights.length > 0 ? aci.errorHighlights.slice(0, 10) : aci.summaryLines.slice(0, 10)).map(
      (l) => `  ${l.slice(0, 180)}`
    )
  ]
    .slice(0, 52)
    .join('\n');

  const packet = {
    schemaVersion: '1.0',
    generatedAt: new Date().toISOString(),
    appName: appName || path.basename(repoDir),
    repoDir,
    ecosystem,
    archetype: classification.archetype,
    recoverableByMinorSourcing: classification.recoverableByMinorSourcing,
    quarantine: classification.quarantine,
    errorSignature: signature,
    buildLogPath: buildLogPath || aci.logPath,
    aciDigest: {
      totalLines: aci.totalLines,
      errorHighlights: aci.errorHighlights.slice(0, 15),
      summaryLines: aci.summaryLines.slice(0, 35)
    },
    appliedCves: (appliedCves || []).map((c) => ({
      cveId: c.cveId,
      packageKey: c.packageKey,
      installedVersion: c.installedVersion,
      targetVersion: c.targetVersion,
      track: c.track,
      minSameMajorFixFloor: c.minSameMajorFixFloor || null
    })),
    implicatedPackages,
    verifiedCandidateMenu,
    repoMapSlices,
    fts5RepairHint: fts5Hint?.best || null,
    playbook: playbook || null,
    attemptHistory: (attemptHistory || []).slice(-3),
    negativeRepairMemory: negativeEntries,
    testedPackageVersions,
    allowedRecoveryActions: Object.values(RECOVERY_ACTIONS),
    policyGuardrails: ['GR-002', 'GR-003', 'GR-004', 'GR-005', 'GR-007', 'GR-009', 'GR-010'],
    compactPromptDigest
  };

  try {
    const outPath = path.join(getStateDir(repoDir), 'evidence', 'BUILD_FAILURE_PACKET.json');
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    atomicWriteFileSync(outPath, JSON.stringify(packet, null, 2) + '\n');
    packet.packetPath = outPath;
  } catch {
    packet.packetPath = null;
  }

  return packet;
}

/**
 * Deterministic Computational Policy Fence validating an inferential agent's recovery hypothesis
 * BEFORE any manifest or source file is modified. Blocks hallucinated versions, quarantined artifacts,
 * unapproved major jumps (GR-007), imminent-EOL versions (GR-009), floor regressions, and test/secret tampering.
 */
export function validateRecoveryHypothesis({
  hypothesis,
  packet,
  minEolMonths = 3,
  referenceDate = null,
  eolCatalog = null,
  allowUnlistedVersion = false,
  majorApproved = false,
  antiRepeatBlocklist = null
} = {}) {
  const violations = [];
  if (!hypothesis || typeof hypothesis !== 'object') {
    return { valid: false, violations: ['Hypothesis must be a structured JSON object.'] };
  }

  const action = String(hypothesis.action || '').trim();
  if (!Object.values(RECOVERY_ACTIONS).includes(action)) {
    violations.push(`Unsupported recovery action "${action}". Allowed: ${Object.values(RECOVERY_ACTIONS).join(', ')}`);
    return { valid: false, violations };
  }

  // Enforce fileEdits guardrails across EVERY action (never let STOP_AND_ESCALATE or version actions sneak raw fileEdits!)
  const rawFileEdits = Array.isArray(hypothesis.fileEdits) ? hypothesis.fileEdits : [];
  if (action !== RECOVERY_ACTIONS.SURGICAL_CALLSITE_FIX && rawFileEdits.length > 0) {
    violations.push(
      `GR-005: Action ${action} does not permit arbitrary fileEdits (${rawFileEdits.length} rejected); only SURGICAL_CALLSITE_FIX may carry validated fileEdits.`
    );
    return { valid: false, violations };
  }

  if (action === RECOVERY_ACTIONS.STOP_AND_ESCALATE || action === RECOVERY_ACTIONS.ISOLATE_POISON_PILL_KEEP_CLEAN_QUICK_WINS) {
    return { valid: true, violations: [] };
  }

  const versionChanges = Array.isArray(hypothesis.changes)
    ? hypothesis.changes
    : hypothesis.packageKey && hypothesis.targetVersion
      ? [{ packageKey: hypothesis.packageKey, targetVersion: hypothesis.targetVersion }]
      : [];

  if (
    [
      RECOVERY_ACTIONS.UPGRADE_TO_LATEST_SAFE_MINOR,
      RECOVERY_ACTIONS.STEP_DOWN_COMPATIBLE_MINOR,
      RECOVERY_ACTIONS.ALIGN_COMPANION_OR_TRANSITIVE_MINOR,
      RECOVERY_ACTIONS.UNBLOCK_QUARANTINED_TRANSITIVE_MINOR
    ].includes(action)
  ) {
    if (versionChanges.length === 0) {
      violations.push(`Action ${action} requires at least one { packageKey, targetVersion } change.`);
    }
    if (versionChanges.length > 5) {
      violations.push(`GR-005: Refusing ${versionChanges.length} package mutations in one recovery step (max 5).`);
    }
  }

  const menu = packet?.verifiedCandidateMenu || {};
  const cveMap = new Map((packet?.appliedCves || []).map((c) => [String(c.packageKey || '').toLowerCase(), c]));

  // Hard Deterministic NEVER-REPEAT Failure Enforcement (ignores transient infra blips)
  const blockedVersionPairs = new Map();
  const blockedActionsSet = new Set();
  for (const neg of Array.isArray(packet?.negativeRepairMemory) ? packet.negativeRepairMemory : []) {
    if (!neg || neg.isTransientInfra || String(neg.outcomeType || '').toUpperCase() === 'TRANSIENT_INFRA') continue;
    const nPkg = String(neg.packageKey || '').trim().toLowerCase();
    const nVer = String(neg.attemptedVersion || '').trim();
    if (nPkg && nVer) {
      blockedVersionPairs.set(
        `${nPkg}@${nVer}`,
        `${neg.outcomeType || 'FAILED'}: ${String(neg.rejectionReason || 'previously failed').slice(0, 140)}`
      );
    }
  }
  if (antiRepeatBlocklist && typeof antiRepeatBlocklist === 'object') {
    for (const pair of antiRepeatBlocklist.blockedVersionPairs || []) {
      const k = String(pair || '').trim().toLowerCase();
      if (k) blockedVersionPairs.set(k, antiRepeatBlocklist.reasons?.[pair] || antiRepeatBlocklist.reasons?.[k] || 'blocked by anti-repeat failure memory');
    }
    for (const act of antiRepeatBlocklist.blockedActions || []) {
      const a = String(act || '').trim();
      if (a && a !== RECOVERY_ACTIONS.STOP_AND_ESCALATE && a !== RECOVERY_ACTIONS.ISOLATE_POISON_PILL_KEEP_CLEAN_QUICK_WINS) {
        blockedActionsSet.add(a);
      }
    }
  }
  if (versionChanges.length === 0 && blockedActionsSet.has(action)) {
    violations.push(
      `ANTI_REPEAT_FAILURE_BLOCKED: Refusing to repeat previously failed recovery action "${action}" (${antiRepeatBlocklist?.reasons?.[action] || 'already failed for this signature'}).`
    );
  }

  for (const ch of versionChanges) {
    const pkg = String(ch.packageKey || '').trim();
    const ver = String(ch.targetVersion || '').trim();
    if (!pkg || !ver) {
      violations.push('Every recovery change must specify non-empty packageKey and targetVersion.');
      continue;
    }

    const pairKey = `${pkg.toLowerCase()}@${ver}`;
    if (blockedVersionPairs.has(pairKey)) {
      violations.push(
        `ANTI_REPEAT_FAILURE_BLOCKED: Refusing to repeat previously failed version ${pkg}@${ver} (${blockedVersionPairs.get(pairKey)}).`
      );
    }

    const menuEntry =
      menu[pkg] || Object.entries(menu).find(([k]) => k.toLowerCase() === pkg.toLowerCase())?.[1] || null;
    const cve = cveMap.get(pkg.toLowerCase()) || null;

    // 1. Closed verified menu check (zero hallucinated versions!)
    if (menuEntry) {
      if ((menuEntry.quarantinedVersions || []).includes(ver)) {
        violations.push(`Quarantined version rejected: ${pkg}@${ver} is quarantined in internal Nexus.`);
      }
      if (
        Array.isArray(menuEntry.sameMajorCandidateLadder) &&
        menuEntry.sameMajorCandidateLadder.length > 0 &&
        !menuEntry.sameMajorCandidateLadder.includes(ver)
      ) {
        violations.push(
          `Hallucinated/unverified version rejected: ${pkg}@${ver} is NOT in the verified non-quarantined Nexus candidate ladder [${menuEntry.sameMajorCandidateLadder.join(', ')}].`
        );
      }
    } else if (!allowUnlistedVersion) {
      violations.push(
        `Unverified package rejected: ${pkg} has no verified non-quarantined Nexus candidate ladder in BuildFailurePacket.`
      );
    }

    // 2. Same-major fence (GR-007) — majorApproved is strictly caller-controlled, NEVER read from untrusted hypothesis JSON
    const baseVer = menuEntry?.installedVersion || cve?.installedVersion || null;
    if (baseVer && !majorApproved) {
      const fromMajor = parseVersion(baseVer).major;
      const toMajor = parseVersion(ver).major;
      if (toMajor !== fromMajor) {
        violations.push(
          `GR-007: Silent major upgrade blocked during build recovery (${pkg}: ${baseVer} -> ${ver}). Requires explicit major upgrade approval.`
        );
      }
    }

    // 3. Min-fix floor check (never regress below a CVE's fixed version!)
    const floor = menuEntry?.minSafeFixFloor || cve?.minSameMajorFixFloor || null;
    if (floor && compareVersions(ver, floor) < 0) {
      violations.push(
        `Security regression blocked: ${pkg}@${ver} is older than CVE minimum fixed version ${floor}.`
      );
    }

    // 4. EOL horizon fence (GR-009)
    const eol = evaluateEolHorizon(pkg, ver, { referenceDate, minEolMonths, eolCatalog });
    if (!eol.safe) {
      violations.push(
        `GR-009: Imminent-EOL version rejected (${pkg}@${ver}, EOL ${eol.eolDate}, ${eol.remainingDays}d remaining < ${minEolMonths}m policy).`
      );
    }
  }

  if (action === RECOVERY_ACTIONS.SURGICAL_CALLSITE_FIX) {
    const edits = Array.isArray(hypothesis.fileEdits) ? hypothesis.fileEdits : [];
    if (edits.length === 0) {
      violations.push('SURGICAL_CALLSITE_FIX requires non-empty fileEdits.');
    }
    if (edits.length > 5) {
      violations.push(`GR-005: SURGICAL_CALLSITE_FIX exceeds blast-radius cap (${edits.length} > 5 files).`);
    }
    let totalNetLines = 0;
    for (const fe of edits) {
      const targetLines = typeof fe?.target === 'string' ? fe.target.split(/\r?\n/).length : 0;
      const replLines = typeof fe?.replacement === 'string' ? fe.replacement.split(/\r?\n/).length : 0;
      totalNetLines += Math.max(targetLines, replLines);
      const rawPath = String(fe?.path || '').trim();
      const normPath = rawPath.replace(/\\/g, '/');
      if (path.isAbsolute(rawPath) || /(?:^|\/)\.\.(?:\/|$)/.test(normPath)) {
        violations.push(`GR-005: Path traversal or absolute path blocked in fileEdits ("${rawPath}").`);
      }
      if (/^\.foss-remediator\/(?:state\.json|audit-log\.jsonl|checkpoints\/)/i.test(normPath)) {
        violations.push(`GR-006: Immutable harness control file blocked in fileEdits ("${rawPath}").`);
      }
    }
    if (totalNetLines > 150) {
      violations.push(`GR-005: SURGICAL_CALLSITE_FIX exceeds net changed lines cap (${totalNetLines} > 150 lines).`);
    }
    for (const fe of edits) {
      const rawPath = String(fe?.path || '').trim();
      const rel = rawPath.replace(/\\/g, '/').replace(/^\.\//, '');
      if (!rel || path.isAbsolute(rawPath) || /(?:^|\/)\.\.(?:\/|$)/.test(rel)) {
        violations.push(`GR-005: Refusing unsafe/path-traversal file edit "${rawPath}".`);
        continue;
      }
      if (/^\.foss-remediator\/(?:state\.json|audit-log\.jsonl|checkpoints\/)/i.test(rel)) {
        violations.push(`GR-006: Refusing to modify immutable harness control file "${rel}".`);
      }
      if (
        /(?:^|\/)(?:test|tests|__tests__|spec|specs|src\/test)\//i.test(rel) ||
        /(?:test|tests|spec)\.(?:java|kt|kts|ts|tsx|js|jsx|mjs|cjs|py|cs|go|rb|php|rs)$/i.test(rel) ||
        /(?:^|\/)test_[^/]+\.py$/i.test(rel) ||
        /(?:^|\/)[^/]+_test\.(?:go|rb|py|rs)$/i.test(rel)
      ) {
        violations.push(`GR-002: Refusing to modify test file "${rel}" during build recovery.`);
      }
      if (/(?:^|\/)\.env|\.(?:pem|key|jks|p12|pfx|keystore)|credentials|application-prod\.(?:properties|ya?ml)|secrets?\./i.test(rel)) {
        violations.push(`GR-004: Refusing to modify secret/config file "${rel}".`);
      }
    }
  }

  return { valid: violations.length === 0, violations };
}

async function applyVersionChangesViaAdapter({ repoDir, adapter, changes = [], actionNote = null }) {
  const applied = [];
  for (const ch of changes) {
    if (!adapter || typeof adapter.remediate !== 'function') {
      throw new Error('Adapter does not support deterministic manifest remediation.');
    }
    const res = await adapter.remediate(repoDir, {
      action: 'UPDATE_VERSION',
      cveId: ch.cveId || 'BUILD-RECOVERY',
      packageKey: ch.packageKey,
      targetVersion: ch.targetVersion,
      overrideMode: ch.overrideMode || 'DEPENDENCY_MANAGEMENT',
      temporaryComment: actionNote || `FOSS-REMEDIATOR BUILD-RECOVERY ALIGNMENT (${ch.packageKey}@${ch.targetVersion})`
    });
    applied.push({ packageKey: ch.packageKey, targetVersion: ch.targetVersion, applied: Boolean(res?.applied), detail: res });
  }
  return applied;
}

function tryParseStructuredFts5Recipe(fts5Hint) {
  const content = fts5Hint?.best?.content || '';
  const match = String(content).match(/RECOVERY_RECIPE_JSON:(\{[^\n]+\})/);
  if (!match) return null;
  try {
    return JSON.parse(match[1]);
  } catch {
    return null;
  }
}

/**
 * Executes the Thoughtworks 4-Stage Build-Failure Recovery Loop:
 *   Stage 0A (0 tokens): SQLite FTS5 Verified Build-Repair Memory replay
 *   Stage 0B (0 tokens): Computational Same-Major Nexus Candidate Ladder (latest minor / step-down >= minFix)
 *   Stage 0C (0 tokens): Computational Poison-Pill Bisection (preserve clean Quick Wins on multi-CVE failure)
 *   Stage 1-3 (Bounded Inference, max 3 hypotheses): BuildFailurePacket -> Inferential Reasoner ->
 *     Deterministic Policy Fence (GR-001..GR-010) -> Real Build Oracle -> Promote verified recipe to FTS5!
 */
export async function runBestEffortBuildRecovery({
  repoDir,
  appName = null,
  ecosystem = null,
  adapter = null,
  appliedCves = [],
  prePatchSnapshot = null,
  initialBuildResult = null,
  buildProbe,
  nexusResultsByKey = new Map(),
  queryNexusFn = null,
  quarantineRegistry = null,
  ledger = null,
  repoMap = null,
  reasonerCallback = null,
  maxHypotheses = 3,
  maxBisectRounds = undefined,
  maxBisectDurationMs = undefined,
  minEolMonths = 3,
  referenceDate = null,
  eolCatalog = null,
  progress = null
} = {}) {
  const rsiRuntimeTuning = loadRsiRuntimeTuningOverlay();
  const resolvedMaxBisectRounds =
    maxBisectRounds !== undefined && maxBisectRounds !== null
      ? Number(maxBisectRounds)
      : process.env.FOSS_MAX_BISECT_ROUNDS
        ? Number(process.env.FOSS_MAX_BISECT_ROUNDS)
        : rsiRuntimeTuning?.maxBisectRounds ?? 8;
  const resolvedMaxBisectDurationMs =
    maxBisectDurationMs !== undefined && maxBisectDurationMs !== null
      ? Number(maxBisectDurationMs)
      : process.env.FOSS_MAX_BISECT_DURATION_MS
        ? Number(process.env.FOSS_MAX_BISECT_DURATION_MS)
        : rsiRuntimeTuning?.maxBisectDurationMs ?? 300_000;
  const trace = [];
  if (typeof buildProbe !== 'function') {
    return {
      recovered: false,
      partialQuickWinsPreserved: false,
      recoveredBy: null,
      buildStatus: 'BUILD_FAILED',
      buildDetail: initialBuildResult?.error || initialBuildResult?.output || 'No buildProbe available for recovery.',
      trace,
      packet: null
    };
  }

  const initialOutput = String(initialBuildResult?.output || '');
  const initialError = String(initialBuildResult?.error || '');

  // Broadcast any freshly discovered 403 quarantined artifacts to the portfolio-wide SharedQuarantineRegistry
  if (quarantineRegistry && typeof quarantineRegistry.recordFromBuildLog === 'function') {
    quarantineRegistry.recordFromBuildLog({ ecosystem, output: initialOutput, errorMessage: initialError });
  }

  // Query Nexus in parallel for any newly implicated transitive/companion packages seen in the build error
  const initialImplicated = extractImplicatedPackagesFromBuildError({
    output: initialOutput,
    error: initialError,
    ecosystem,
    appliedCves
  });
  const enrichedNexusMap = new Map(nexusResultsByKey instanceof Map ? nexusResultsByKey.entries() : []);
  if (typeof queryNexusFn === 'function') {
    const missingImplicated = initialImplicated.filter((imp) => {
      const k = imp.packageKey.toLowerCase();
      return !enrichedNexusMap.has(k) && !enrichedNexusMap.has(`${ecosystem || ''}::${k}`);
    });
    if (missingImplicated.length > 0) {
      await mapWithConcurrency(missingImplicated, 8, async (imp) => {
        const k = imp.packageKey.toLowerCase();
        try {
          const info = await queryNexusFn({ ecosystem, packageKey: imp.packageKey });
          if (info) {
            enrichedNexusMap.set(k, info);
            enrichedNexusMap.set(`${ecosystem || ''}::${k}`, info);
          }
        } catch {
          // non-fatal
        }
      });
    }
  }

  // Query SQLite FTS5 Verified Build-Repair Memory
  let fts5Hint = null;
  if (ledger) {
    try {
      const prelimClass = classifyBuildFailureArchetype({ output: initialOutput, error: initialError, ecosystem });
      const prelimSig = normalizeBuildErrorSignature({
        archetype: prelimClass.archetype,
        output: initialOutput,
        error: initialError,
        implicatedPackages: initialImplicated
      });
      const hits = lookupBuildRepairHint(ledger, {
        errorExcerpt: `${prelimSig.signatureId} ${prelimSig.queryText}`,
        ecosystem
      });
      if (Array.isArray(hits) && hits.length > 0) {
        fts5Hint = { best: hits[0], hits };
      }
    } catch {
      fts5Hint = null;
    }
  }

  let currentPacket = buildFailureReasoningPacket({
    repoDir,
    appName,
    ecosystem,
    buildOutput: initialOutput,
    buildError: initialError,
    buildLogPath: initialBuildResult?.logPath || null,
    appliedCves,
    nexusResultsByKey: enrichedNexusMap,
    fts5Hint,
    repoMap,
    minEolMonths,
    referenceDate,
    eolCatalog
  });

  const failedSnapshot = captureManifestSnapshot(repoDir, [], repoMap);
  const patchedQuickWins = (appliedCves || []).filter((c) => (c.patched || c.remediationApplied) && c.targetVersion);
  const patchUnits = consolidatePatchUnitsByPackageKey(patchedQuickWins);
  const logImplicatedPkgSet = new Set(
    (currentPacket.implicatedPackages || [])
      .filter((p) => (p.reasons || []).some((r) => !String(r).startsWith('direct-cve:')))
      .map((p) => String(p.packageKey || '').toLowerCase())
  );
  const testedPackageVersions = new Set(patchUnits.map((u) => `${u.normKey}@${u.targetVersion}`));

  const persistVerifiedRecoveryToFts5 = (recipe, summaryText) => {
    if (!ledger) return;
    try {
      recordBuildErrorRecoveryRecipe(ledger, {
        signatureId: currentPacket.errorSignature.signatureId,
        ecosystem,
        errorSignature: currentPacket.errorSignature.queryText,
        archetype: currentPacket.archetype,
        recipe,
        summaryText,
        applicationId: appName
      });
    } catch {
      // non-fatal
    }
  };

  // ── Stage 0A (0 LLM Tokens): Replay Verified SQLite FTS5 Build-Repair Recipe ──
  const fts5Recipe = tryParseStructuredFts5Recipe(fts5Hint);
  if (fts5Recipe && fts5Recipe.changes?.length > 0 && adapter) {
    const check = validateRecoveryHypothesis({
      hypothesis: fts5Recipe,
      packet: currentPacket,
      minEolMonths,
      referenceDate,
      eolCatalog
    });
    if (check.valid) {
      progress?.appStage?.({
        appName,
        stage: 'BUILD_RECOVERY_FTS5',
        detail: `Replaying 0-token verified FTS5 recipe (${fts5Recipe.action})`
      });
      const extraSnapshotPaths = Array.isArray(fts5Recipe?.fileEdits)
        ? fts5Recipe.fileEdits.map((fe) => String(fe?.path || '').trim()).filter(Boolean)
        : [];
      const beforeTry = captureManifestSnapshot(repoDir, extraSnapshotPaths, repoMap);
      try {
        await applyVersionChangesViaAdapter({
          repoDir,
          adapter,
          changes: fts5Recipe.changes,
          actionNote: `FTS5 verified build-recovery replay (${currentPacket.errorSignature.signatureId})`
        });
        const probeRes = await buildProbe({ attempt: 'stage-0a-fts5', recoveryAction: fts5Recipe.action });
        trace.push({
          stage: 'STAGE_0A_FTS5_REPLAY',
          tokensUsed: 0,
          hypothesis: fts5Recipe,
          passed: Boolean(probeRes?.passed),
          detail: probeRes?.passed ? 'Verified FTS5 recipe resolved build at 0 LLM tokens.' : String(probeRes?.error || probeRes?.output || '').slice(0, 200)
        });
        if (probeRes?.passed) {
          return {
            recovered: true,
            partialQuickWinsPreserved: false,
            recoveredBy: 'FTS5_VERIFIED_RECIPE_ZERO_TOKEN',
            appliedChanges: fts5Recipe.changes,
            buildStatus: 'BUILD_PASSED_AFTER_AUTO_RECOVERY',
            buildDetail: `Build recovered at 0 LLM tokens via verified FTS5 repair recipe (${fts5Recipe.action}: ${fts5Recipe.changes.map((c) => `${c.packageKey}@${c.targetVersion}`).join(', ')}).`,
            buildResult: probeRes,
            trace,
            packet: currentPacket
          };
        }
      } catch (err) {
        trace.push({ stage: 'STAGE_0A_FTS5_REPLAY', tokensUsed: 0, passed: false, detail: err.message });
      }
      restoreManifestSnapshot(repoDir, beforeTry);
    }
  }

  // ── Stage 0B (0 LLM Tokens): Deduplicated, Implicated-First Same-Major Minor Candidate Ladder ──
  if (currentPacket.recoverableByMinorSourcing && adapter) {
    const orderedUnits = [...patchUnits].sort((a, b) => {
      const aImp = logImplicatedPkgSet.has(a.normKey) ? 0 : 1;
      const bImp = logImplicatedPkgSet.has(b.normKey) ? 0 : 1;
      return aImp - bImp;
    });
    for (const unit of orderedUnits) {
      const menuEntry =
        currentPacket.verifiedCandidateMenu?.[unit.packageKey] ||
        Object.entries(currentPacket.verifiedCandidateMenu || {}).find(([k]) => k.toLowerCase() === unit.normKey)?.[1];
      const ladder = (menuEntry?.sameMajorCandidateLadder || []).filter((v) => {
        if (v === unit.targetVersion) return false;
        if (testedPackageVersions.has(`${unit.normKey}@${v}`)) return false;
        if (quarantineRegistry?.isQuarantined?.(unit.packageKey, v)) return false;
        return true;
      });
      for (const altVer of ladder.slice(0, 2)) {
        testedPackageVersions.add(`${unit.normKey}@${altVer}`);
        const primaryCveId = unit.cveIds[0] || 'BUILD-RECOVERY';
        const hyp = {
          action:
            compareVersions(altVer, unit.targetVersion) > 0
              ? RECOVERY_ACTIONS.UPGRADE_TO_LATEST_SAFE_MINOR
              : RECOVERY_ACTIONS.STEP_DOWN_COMPATIBLE_MINOR,
          changes: [{ cveId: primaryCveId, packageKey: unit.packageKey, targetVersion: altVer }],
          rationale: `Computational same-major Nexus ladder candidate ${unit.packageKey}@${altVer} (replacing ${unit.targetVersion}, covers ${unit.cveIds.join(', ')})`
        };
        const check = validateRecoveryHypothesis({
          hypothesis: hyp,
          packet: currentPacket,
          minEolMonths,
          referenceDate,
          eolCatalog
        });
        if (!check.valid) continue;

        const beforeTry = captureManifestSnapshot(repoDir, [], repoMap);
        try {
          await applyVersionChangesViaAdapter({ repoDir, adapter, changes: hyp.changes });
          const probeRes = await buildProbe({
            attempt: `stage-0b-ladder-${altVer}`,
            recoveryAction: hyp.action,
            trial: true,
            skipQualityPlugins: true
          });
          if (!probeRes?.passed && quarantineRegistry?.recordFromBuildLog) {
            quarantineRegistry.recordFromBuildLog({
              ecosystem,
              output: probeRes?.output || '',
              errorMessage: probeRes?.error || ''
            });
          }
          trace.push({
            stage: 'STAGE_0B_MINOR_LADDER',
            tokensUsed: 0,
            hypothesis: hyp,
            passed: Boolean(probeRes?.passed),
            detail: probeRes?.passed
              ? `Same-major Nexus ladder candidate ${unit.packageKey}@${altVer} passed build at 0 LLM tokens.`
              : String(probeRes?.error || probeRes?.output || '').slice(0, 200)
          });
          if (probeRes?.passed) {
            persistVerifiedRecoveryToFts5(hyp, `Same-major ladder resolved ${unit.packageKey} -> ${altVer}`);
            const updatedTargetVersions = {};
            for (const cid of unit.cveIds) updatedTargetVersions[cid] = altVer;
            return {
              recovered: true,
              partialQuickWinsPreserved: false,
              recoveredBy: 'COMPUTATIONAL_MINOR_LADDER_ZERO_TOKEN',
              appliedChanges: hyp.changes,
              updatedTargetVersions,
              buildStatus: 'BUILD_PASSED_AFTER_AUTO_RECOVERY',
              buildDetail: `Build recovered at 0 LLM tokens by selecting compatible non-quarantined Nexus minor ${unit.packageKey}@${altVer} (instead of ${unit.targetVersion}).`,
              buildResult: probeRes,
              trace,
              packet: currentPacket
            };
          }
        } catch (err) {
          trace.push({ stage: 'STAGE_0B_MINOR_LADDER', tokensUsed: 0, hypothesis: hyp, passed: false, detail: err.message });
        }
        restoreManifestSnapshot(repoDir, beforeTry);
      }
    }
  }

  // ── Stage 0B.5 (0 LLM Tokens): Deterministic Cohesive Companion-Family Alignment on Version Skew / Peer Conflicts ──
  if (
    adapter &&
    (currentPacket.archetype === BUILD_FAILURE_ARCHETYPES.COMPANION_VERSION_SKEW ||
      currentPacket.archetype === BUILD_FAILURE_ARCHETYPES.PEER_DEP_CONFLICT)
  ) {
    const companionChanges = [];
    const seenCompanions = new Set();
    const menuEntries = Object.entries(currentPacket.verifiedCandidateMenu || {});
    for (const unit of patchUnits) {
      const targetVer = unit.targetVersion;
      if (!targetVer) continue;
      const targetParsed = parseVersion(targetVer);
      const fam = resolveCohesiveBomFamily(unit.packageKey);
      const hintedCompanions = new Set();
      for (const h of COMPANION_FAMILY_HINTS) {
        if (h.match.test(unit.packageKey)) {
          for (const c of h.companions) hintedCompanions.add(c.toLowerCase());
        }
      }
      for (const [menuPkg, menuInfo] of menuEntries) {
        const lowerMenu = menuPkg.toLowerCase();
        if (lowerMenu === unit.normKey || seenCompanions.has(lowerMenu)) continue;
        const sameFamily =
          hintedCompanions.has(lowerMenu) ||
          (fam && resolveCohesiveBomFamily(menuPkg)?.id === fam.id);
        if (!sameFamily) continue;
        const ladder = (menuInfo?.sameMajorCandidateLadder || []).filter(
          (v) => !quarantineRegistry?.isQuarantined?.(menuPkg, v)
        );
        if (ladder.length === 0) continue;
        // Prefer exact matching targetVersion (e.g., jackson-core@2.15.4 matching jackson-databind@2.15.4),
        // else highest safe version on matching major.minor, else latest safe minor in ladder
        const exact = ladder.find((v) => v === targetVer);
        const sameMinor = ladder
          .filter((v) => {
            const pv = parseVersion(v);
            return pv.major === targetParsed.major && pv.minor === targetParsed.minor;
          })
          .sort(compareVersions)
          .pop();
        const chosen = exact || sameMinor || ladder[0];
        if (!chosen || chosen === menuInfo.installedVersion) continue;
        if (testedPackageVersions.has(`${lowerMenu}@${chosen}`)) continue;
        seenCompanions.add(lowerMenu);
        testedPackageVersions.add(`${lowerMenu}@${chosen}`);
        companionChanges.push({
          cveId: unit.cveIds[0] || 'BUILD-RECOVERY',
          packageKey: menuPkg,
          targetVersion: chosen
        });
      }
    }

    if (companionChanges.length > 0) {
      const compHyp = {
        action: RECOVERY_ACTIONS.ALIGN_COMPANION_OR_TRANSITIVE_MINOR,
        changes: companionChanges,
        rationale: `Stage 0B.5 deterministic companion-family alignment for ${currentPacket.archetype}: ${companionChanges.map((c) => `${c.packageKey}@${c.targetVersion}`).join(', ')}`
      };
      const check = validateRecoveryHypothesis({
        hypothesis: compHyp,
        packet: currentPacket,
        minEolMonths,
        referenceDate,
        eolCatalog
      });
      if (check.valid) {
        progress?.appStage?.({
          appName,
          stage: 'BUILD_RECOVERY_COMPANION_ALIGN',
          detail: `Aligning ${companionChanges.length} cohesive companion package(s) at 0 tokens`
        });
        const beforeTry = captureManifestSnapshot(repoDir, [], repoMap);
        try {
          await applyVersionChangesViaAdapter({
            repoDir,
            adapter,
            changes: compHyp.changes,
            actionNote: 'Stage 0B.5 deterministic companion alignment'
          });
          const probeRes = await buildProbe({
            attempt: 'stage-0b5-companion-align',
            recoveryAction: compHyp.action,
            trial: true,
            skipQualityPlugins: true
          });
          trace.push({
            stage: 'STAGE_0B5_COMPANION_ALIGNMENT',
            tokensUsed: 0,
            hypothesis: compHyp,
            passed: Boolean(probeRes?.passed),
            detail: probeRes?.passed
              ? `Deterministic companion alignment resolved ${currentPacket.archetype} at 0 LLM tokens.`
              : String(probeRes?.error || probeRes?.output || '').slice(0, 200)
          });
          if (probeRes?.passed) {
            persistVerifiedRecoveryToFts5(
              compHyp,
              `Stage 0B.5 companion alignment fixed ${currentPacket.archetype}: ${companionChanges.map((c) => `${c.packageKey}@${c.targetVersion}`).join(', ')}`
            );
            return {
              recovered: true,
              partialQuickWinsPreserved: false,
              recoveredBy: 'COMPUTATIONAL_COMPANION_ALIGNMENT_ZERO_TOKEN',
              appliedChanges: compHyp.changes,
              buildStatus: 'BUILD_PASSED_AFTER_AUTO_RECOVERY',
              buildDetail: `Build recovered at 0 LLM tokens via Stage 0B.5 cohesive companion alignment (${companionChanges.map((c) => `${c.packageKey}@${c.targetVersion}`).join(', ')}).`,
              buildResult: probeRes,
              trace,
              packet: currentPacket
            };
          }
        } catch (err) {
          trace.push({ stage: 'STAGE_0B5_COMPANION_ALIGNMENT', tokensUsed: 0, hypothesis: compHyp, passed: false, detail: err.message });
        }
        restoreManifestSnapshot(repoDir, beforeTry);
      }
    }
  }

  // ── Stage 0C (0 LLM Tokens): Error-Guided 1-Build Removal + Time-Boxed & Round-Capped Binary ddmin Bisection ──
  let partialPreservation = null;
  let bisectTelemetry = null;
  if (patchUnits.length > 1 && prePatchSnapshot instanceof Map && adapter) {
    const effectiveMaxBisectRounds = Math.max(1, Number(resolvedMaxBisectRounds) || 8);
    const effectiveMaxBisectDurationMs = Math.max(1_000, Number(resolvedMaxBisectDurationMs) || 300_000);
    const bisectStartedAt = Date.now();
    let bisectProbesUsed = 0;
    let bisectBudgetExhausted = false;
    let bisectBudgetReason = null;

    const hasBisectBudget = () => {
      if (bisectBudgetExhausted) return false;
      const elapsed = Date.now() - bisectStartedAt;
      if (bisectProbesUsed >= effectiveMaxBisectRounds) {
        bisectBudgetExhausted = true;
        bisectBudgetReason = `MAX_BISECT_ROUNDS_REACHED (${bisectProbesUsed}/${effectiveMaxBisectRounds})`;
        return false;
      }
      if (elapsed >= effectiveMaxBisectDurationMs) {
        bisectBudgetExhausted = true;
        bisectBudgetReason = `MAX_BISECT_DURATION_EXCEEDED (${elapsed}ms >= ${effectiveMaxBisectDurationMs}ms)`;
        return false;
      }
      return true;
    };

    progress?.appStage?.({
      appName,
      stage: 'BUILD_RECOVERY_BISECT',
      detail: `Isolating clean Quick Wins across ${patchUnits.length} unique package unit(s) / ${patchedQuickWins.length} CVE(s) (cap=${effectiveMaxBisectRounds} rounds, ${Math.round(effectiveMaxBisectDurationMs / 1000)}s max, 0 tokens)`
    });

    const applyUnitsAndProbe = async (units, attemptLabel) => {
      bisectProbesUsed += 1;
      restoreManifestSnapshot(repoDir, prePatchSnapshot);
      await applyVersionChangesViaAdapter({
        repoDir,
        adapter,
        changes: units.map((u) => ({ cveId: u.cveIds[0], packageKey: u.packageKey, targetVersion: u.targetVersion }))
      });
      let res = await buildProbe({
        attempt: attemptLabel,
        cveId: units.length === 1 ? units[0].cveIds[0] : undefined,
        trial: true,
        offline: true,
        skipQualityPlugins: true
      });
      // Safe offline fallback: if warm offline bisect probe reports a missing local artifact, retry online once!
      if (!res?.passed && /offline mode|not been downloaded from|available in the local repository/i.test(`${res?.output || ''}\n${res?.error || ''}`)) {
        res = await buildProbe({
          attempt: `${attemptLabel}-online-fallback`,
          cveId: units.length === 1 ? units[0].cveIds[0] : undefined,
          trial: true,
          offline: false,
          skipQualityPlugins: true
        });
      }
      if (!res?.passed && quarantineRegistry?.recordFromBuildLog) {
        quarantineRegistry.recordFromBuildLog({
          ecosystem,
          output: res?.output || '',
          errorMessage: res?.error || ''
        });
      }
      return res;
    };

    const cleanUnits = [];
    const breakingUnits = [];
    let alreadyVerifiedCleanBuild = null;

    // Step 0C.1: Fast 1-Build Error-Guided & Fleet Memory Poison-Pill Removal —
    // If either the build error/403 log OR Level-2 Fleet Trajectory/Negative Memory explicitly flagged
    // suspect package(s), drop ONLY those suspect package(s) and test all remaining units in ONE build!
    let memoryPoisonPillPkgSet = new Set();
    if (ledger?.memory?.queryKnownPoisonPills) {
      try {
        const knownPills = ledger.memory.queryKnownPoisonPills({
          ecosystem,
          packageKeys: patchUnits.map((u) => u.packageKey),
          minFailures: 2
        });
        memoryPoisonPillPkgSet = new Set(knownPills.map((p) => String(p.packageKey || '').toLowerCase()).filter(Boolean));
      } catch {
        memoryPoisonPillPkgSet = new Set();
      }
    }
    const combinedSuspectSet = new Set([...logImplicatedPkgSet, ...memoryPoisonPillPkgSet]);
    let suspectUnits = patchUnits.filter((u) => combinedSuspectSet.has(u.normKey));
    let nonSuspectUnits = patchUnits.filter((u) => !combinedSuspectSet.has(u.normKey));
    let guidedSource = memoryPoisonPillPkgSet.size > 0 && logImplicatedPkgSet.size === 0
      ? 'MEMORY_POISON_PILL_FAST_SKIP'
      : memoryPoisonPillPkgSet.size > 0
        ? 'LOG_AND_MEMORY_POISON_PILL_FAST_SKIP'
        : 'ERROR_LOG_GUIDED';

    // If combined suspects covered every unit, fall back to whichever strict subset leaves clean units
    if (nonSuspectUnits.length === 0) {
      const logSus = patchUnits.filter((u) => logImplicatedPkgSet.has(u.normKey));
      const logNon = patchUnits.filter((u) => !logImplicatedPkgSet.has(u.normKey));
      const memSus = patchUnits.filter((u) => memoryPoisonPillPkgSet.has(u.normKey));
      const memNon = patchUnits.filter((u) => !memoryPoisonPillPkgSet.has(u.normKey));
      if (logSus.length > 0 && logNon.length > 0) {
        suspectUnits = logSus;
        nonSuspectUnits = logNon;
        guidedSource = 'ERROR_LOG_GUIDED';
      } else if (memSus.length > 0 && memNon.length > 0) {
        suspectUnits = memSus;
        nonSuspectUnits = memNon;
        guidedSource = 'MEMORY_POISON_PILL_FAST_SKIP';
      }
    }

    if (suspectUnits.length > 0 && nonSuspectUnits.length > 0 && hasBisectBudget()) {
      try {
        const guidedRes = await applyUnitsAndProbe(nonSuspectUnits, 'stage-0c-error-guided-exclude');
        if (guidedRes?.passed) {
          cleanUnits.push(...nonSuspectUnits);
          for (const su of suspectUnits) {
            const fromMem = memoryPoisonPillPkgSet.has(su.normKey);
            breakingUnits.push({
              unit: su,
              error:
                initialError ||
                initialOutput.slice(0, 220) ||
                (fromMem
                  ? 'Fleet-known poison pill excluded in 1 probe by Stage 0C.1 memory fast-skip'
                  : 'Implicated culprit excluded by error-guided Stage 0C.1')
            });
          }
          alreadyVerifiedCleanBuild = {
            snapshot: captureManifestSnapshot(repoDir, [], repoMap),
            res: guidedRes
          };
          trace.push({
            stage: memoryPoisonPillPkgSet.size > 0 ? 'STAGE_0C1_MEMORY_POISON_PILL_FAST_SKIP' : 'STAGE_0C1_ERROR_GUIDED_FAST_SKIP',
            tokensUsed: 0,
            passed: true,
            detail: `Isolated ${nonSuspectUnits.length} clean unit(s) from ${suspectUnits.length} suspect unit(s) in 1 probe via ${guidedSource}.`
          });
        }
      } catch {
        // Fall through to binary ddmin bisection
      }
    }

    // Step 0C.2: Binary ddmin Bisection (O(log2 U) builds, strictly bounded by maxBisectRounds & maxBisectDurationMs!)
    if (!alreadyVerifiedCleanBuild) {
      let lastVerifiedCleanSnapshot = null;
      let lastVerifiedCleanRes = null;
      let lastVerifiedCleanUnits = [];
      const bisectUnits = async (subset, depth = 0) => {
        if (subset.length === 0 || !hasBisectBudget()) return;
        if (subset.length === 1) {
          const u = subset[0];
          try {
            const soloRes = await applyUnitsAndProbe([u], `stage-0c-solo-${u.cveIds[0]}`);
            if (soloRes?.passed) {
              cleanUnits.push(u);
              lastVerifiedCleanSnapshot = captureManifestSnapshot(repoDir, [], repoMap);
              lastVerifiedCleanRes = soloRes;
              lastVerifiedCleanUnits = [u];
            } else {
              breakingUnits.push({ unit: u, error: soloRes?.error || soloRes?.output || 'Build failed in solo probe' });
            }
          } catch (err) {
            breakingUnits.push({ unit: u, error: err.message });
          }
          return;
        }
        // Only probe full subset when depth > 0 (depth === 0 is the full set which ALREADY failed in initialBuildResult!)
        if (depth > 0) {
          try {
            const groupRes = await applyUnitsAndProbe(subset, `stage-0c-ddmin-d${depth}-n${subset.length}`);
            if (groupRes?.passed) {
              cleanUnits.push(...subset);
              lastVerifiedCleanSnapshot = captureManifestSnapshot(repoDir, [], repoMap);
              lastVerifiedCleanRes = groupRes;
              lastVerifiedCleanUnits = [...subset];
              return;
            }
          } catch {
            // Split further
          }
          if (!hasBisectBudget()) return;
        }
        const mid = Math.ceil(subset.length / 2);
        await bisectUnits(subset.slice(0, mid), depth + 1);
        if (!hasBisectBudget()) return;
        await bisectUnits(subset.slice(mid), depth + 1);
      };

      await bisectUnits(patchUnits, 0);

      // Any unprobed units when budget capped are treated as unverified/excluded so clean subset stays 100% verified!
      const probedKeys = new Set([
        ...cleanUnits.map((u) => u.normKey),
        ...breakingUnits.map((b) => b.unit.normKey)
      ]);
      if (bisectBudgetExhausted) {
        for (const u of patchUnits) {
          if (!probedKeys.has(u.normKey)) {
            breakingUnits.push({
              unit: u,
              error: `Skipped due to bisect budget cap (${bisectBudgetReason})`
            });
          }
        }
      }

      if (cleanUnits.length > 0 && breakingUnits.length > 0) {
        if (
          lastVerifiedCleanSnapshot &&
          lastVerifiedCleanRes?.passed &&
          lastVerifiedCleanUnits.length === cleanUnits.length
        ) {
          alreadyVerifiedCleanBuild = { snapshot: lastVerifiedCleanSnapshot, res: lastVerifiedCleanRes };
        } else if (hasBisectBudget()) {
          const combinedCleanRes = await applyUnitsAndProbe(cleanUnits, 'stage-0c-clean-batch');
          if (combinedCleanRes?.passed) {
            alreadyVerifiedCleanBuild = {
              snapshot: captureManifestSnapshot(repoDir, [], repoMap),
              res: combinedCleanRes
            };
          }
        } else if (lastVerifiedCleanSnapshot && lastVerifiedCleanRes?.passed && lastVerifiedCleanUnits.length > 0) {
          // Budget exhausted before combined probe: preserve the largest already-verified clean subset!
          const keptSet = new Set(lastVerifiedCleanUnits.map((u) => u.normKey));
          const demoted = cleanUnits.filter((u) => !keptSet.has(u.normKey));
          cleanUnits.length = 0;
          cleanUnits.push(...lastVerifiedCleanUnits);
          for (const d of demoted) {
            breakingUnits.push({ unit: d, error: `Deferred due to bisect budget cap (${bisectBudgetReason})` });
          }
          alreadyVerifiedCleanBuild = { snapshot: lastVerifiedCleanSnapshot, res: lastVerifiedCleanRes };
        }
      }
    }

    const bisectDurationMs = Date.now() - bisectStartedAt;
    bisectTelemetry = {
      probesUsed: bisectProbesUsed,
      maxBisectRounds: effectiveMaxBisectRounds,
      durationMs: bisectDurationMs,
      maxBisectDurationMs: effectiveMaxBisectDurationMs,
      budgetExhausted: bisectBudgetExhausted,
      budgetReason: bisectBudgetReason,
      cleanUnitsCount: cleanUnits.length,
      breakingUnitsCount: breakingUnits.length
    };
    if (bisectBudgetExhausted) {
      trace.push({
        stage: 'STAGE_0C_BISECT_BUDGET_CAPPED',
        tokensUsed: 0,
        passed: Boolean(alreadyVerifiedCleanBuild),
        detail: `Bisect stopped cleanly at budget cap: ${bisectBudgetReason} (elapsed=${bisectDurationMs}ms, probes=${bisectProbesUsed}, preservedCleanUnits=${cleanUnits.length}).`
      });
    }

    if (alreadyVerifiedCleanBuild && cleanUnits.length > 0 && breakingUnits.length > 0) {
      const cleanCveIds = cleanUnits.flatMap((u) => u.cveIds);
      const breakingCveIds = breakingUnits.flatMap((b) => b.unit.cveIds);
      const breakingDetails = breakingUnits.flatMap((b) =>
        b.unit.cveIds.map((cid) => ({
          cveId: cid,
          packageKey: b.unit.packageKey,
          error: String(b.error).slice(0, 220)
        }))
      );
      partialPreservation = {
        cleanSnapshot: alreadyVerifiedCleanBuild.snapshot,
        cleanCveIds,
        breakingCveIds,
        breakingDetails,
        buildResult: alreadyVerifiedCleanBuild.res,
        bisectTelemetry
      };
      trace.push({
        stage: 'STAGE_0C_POISON_PILL_BISECT',
        tokensUsed: 0,
        passed: true,
        detail: `Isolated ${cleanCveIds.length} clean Quick Win(s) (${cleanCveIds.join(', ')}) from ${breakingCveIds.length} breaking CVE(s) (${breakingCveIds.join(', ')}) in ${bisectProbesUsed} probe(s) / ${bisectDurationMs}ms.`
      });
    }
    // Restore failed snapshot before entering Stage 1-3 so inferential reasoner can attempt full recovery first
    restoreManifestSnapshot(repoDir, failedSnapshot);
  }

  // ── Stage 1-3 (Bounded Inferential Build-Failure Reasoner, <= maxHypotheses, 1-Call Ranked Hypotheses + Negative Memory) ──
  const attemptHistory = [];
  const inSessionNegativeMemory = [];
  let llmCallsUsed = 0;
  let hypothesesEvaluated = 0;
  let lastFenceRejected = false;

  const loadNegativeMemory = (sigId) => {
    const persisted =
      ledger && typeof ledger.listNegativeRepairMemory === 'function'
        ? ledger.listNegativeRepairMemory({ errorSignatureId: sigId, ecosystem, limit: 8 })
        : [];
    return [...inSessionNegativeMemory, ...persisted].slice(0, 10);
  };

  const recordNegativeAttempt = (hypothesis, reason, outcomeType = 'BUILD_FAILED') => {
    const changes = Array.isArray(hypothesis?.changes)
      ? hypothesis.changes
      : hypothesis?.packageKey && hypothesis?.targetVersion
        ? [{ packageKey: hypothesis.packageKey, targetVersion: hypothesis.targetVersion }]
        : [];
    const primary = changes[0] || {};
    const entry = {
      applicationId: appName || path.basename(repoDir),
      ecosystem: ecosystem || 'unknown',
      errorSignatureId: currentPacket.errorSignature?.signatureId || 'unknown',
      packageKey: primary.packageKey || hypothesis?.packageKey || null,
      attemptedVersion: primary.targetVersion || hypothesis?.targetVersion || null,
      attemptedAction: hypothesis?.action || 'UNKNOWN',
      rejectionReason: String(reason || '').slice(0, 300),
      outcomeType
    };
    inSessionNegativeMemory.unshift(entry);
    if (ledger && typeof ledger.recordNegativeRepairAttempt === 'function') {
      try {
        ledger.recordNegativeRepairAttempt(entry);
      } catch {
        // non-fatal
      }
    }
  };

  // Inject any pre-existing SQLite negative repair memory into initial Stage 2 packet before first LLM call
  const initialNegMem = loadNegativeMemory(currentPacket.errorSignature?.signatureId);
  if (initialNegMem.length > 0) {
    currentPacket = buildFailureReasoningPacket({
      repoDir,
      appName,
      ecosystem,
      buildOutput: initialOutput,
      buildError: initialError,
      buildLogPath: initialBuildResult?.logPath || null,
      appliedCves,
      nexusResultsByKey: enrichedNexusMap,
      fts5Hint,
      repoMap,
      minEolMonths,
      referenceDate,
      eolCatalog,
      attemptHistory,
      negativeRepairMemory: initialNegMem
    });
  }

  if (typeof reasonerCallback === 'function' && currentPacket.recoverableByMinorSourcing) {
    const budget = Math.max(1, Math.min(3, Number(maxHypotheses) || 3));
    let exhaustedOrStopped = false;
    for (let attempt = 1; attempt <= budget && !exhaustedOrStopped && hypothesesEvaluated < budget; attempt++) {
      const modelRouting = selectModelForTask({
        component: 'build_recovery',
        passNumber: attempt,
        priorAttemptsFailed: attemptHistory.length,
        priorPolicyFenceRejected: lastFenceRejected
      });
      progress?.appStage?.({
        appName,
        stage: 'BUILD_RECOVERY_REASONER',
        detail: `Inferential build-failure reasoning call ${attempt}/${budget} (${modelRouting.tier})`
      });

      const callStartMs = Date.now();
      let rawResponse = null;
      try {
        llmCallsUsed += 1;
        rawResponse = await reasonerCallback(currentPacket, {
          attempt,
          maxHypotheses: budget,
          remainingBudget: budget - hypothesesEvaluated,
          modelRouting
        });
      } catch (err) {
        trace.push({ stage: `STAGE_2_REASONER_${attempt}`, passed: false, detail: `Reasoner error: ${err.message}` });
        break;
      }
      const callLatencyMs = Date.now() - callStartMs;
      if (!rawResponse) break;

      // Support 1-Call rankedHypotheses: [H1, H2, H3] (or direct array) alongside legacy single-hypothesis object
      const candidateBatch = Array.isArray(rawResponse)
        ? rawResponse.filter(Boolean).slice(0, budget - hypothesesEvaluated)
        : Array.isArray(rawResponse?.rankedHypotheses) && rawResponse.rankedHypotheses.length > 0
          ? rawResponse.rankedHypotheses.filter(Boolean).slice(0, budget - hypothesesEvaluated)
          : [rawResponse];

      let batchRecovered = false;
      let batchOutcomeCode = 'NO_CANDIDATE_PASSED';

      for (let hIdx = 0; hIdx < candidateBatch.length && hypothesesEvaluated < budget; hIdx++) {
        const hypothesis = candidateBatch[hIdx];
        hypothesesEvaluated += 1;
        const evalTag = candidateBatch.length > 1 ? `${attempt}_H${hIdx + 1}` : `${attempt}`;

        const antiRepeatBlocklist =
          ledger?.memory?.buildAntiRepeatFailureBlocklist?.({
            ecosystem,
            packageKeys: (appliedCves || []).map((c) => c.packageKey).filter(Boolean),
            errorSignatureId: currentPacket?.errorSignature?.signatureId || null
          }) || null;
        const fence = validateRecoveryHypothesis({
          hypothesis,
          packet: currentPacket,
          minEolMonths,
          referenceDate,
          eolCatalog,
          antiRepeatBlocklist
        });
        if (!fence.valid) {
          lastFenceRejected = true;
          recordNegativeAttempt(hypothesis, fence.violations.join('; '), 'POLICY_FENCE_REJECTED');
          attemptHistory.push({
            attempt: hypothesesEvaluated,
            hypothesis,
            rejectedByPolicyFence: true,
            violations: fence.violations
          });
          trace.push({
            stage: `STAGE_2_POLICY_FENCE_${evalTag}`,
            hypothesis,
            passed: false,
            rejectedByPolicyFence: true,
            violations: fence.violations
          });
          continue;
        }
        lastFenceRejected = false;

        if (hypothesis.action === RECOVERY_ACTIONS.STOP_AND_ESCALATE) {
          trace.push({
            stage: `STAGE_2_STOP_ESCALATE_${evalTag}`,
            hypothesis,
            passed: false,
            detail: hypothesis.rationale || 'Reasoner determined build failure requires human/environment intervention.'
          });
          batchOutcomeCode = 'STOP_AND_ESCALATE';
          exhaustedOrStopped = true;
          break;
        }

        if (hypothesis.action === RECOVERY_ACTIONS.ISOLATE_POISON_PILL_KEEP_CLEAN_QUICK_WINS && partialPreservation) {
          restoreManifestSnapshot(repoDir, partialPreservation.cleanSnapshot);
          trace.push({
            stage: `STAGE_2_ISOLATE_PARTIAL_${evalTag}`,
            hypothesis,
            passed: true,
            detail: `Reasoner confirmed isolating ${partialPreservation.breakingCveIds.join(', ')} while preserving ${partialPreservation.cleanCveIds.length} verified Quick Wins.`
          });
          if (ledger && typeof ledger.recordLlmInvocation === 'function') {
            try {
              ledger.recordLlmInvocation({
                applicationId: appName || path.basename(repoDir),
                component: 'build_recovery',
                modelTier: modelRouting.tier,
                modelName: modelRouting.model,
                passNumber: attempt,
                escalated: modelRouting.escalated,
                escalationReason: modelRouting.escalationReason,
                promptTokens: rawResponse?.usage?.promptTokens ?? estimateTokensFromText(currentPacket.compactPromptDigest),
                cachedTokens: rawResponse?.usage?.cachedTokens ?? 0,
                completionTokens: rawResponse?.usage?.completionTokens ?? estimateTokensFromText(JSON.stringify(rawResponse)),
                latencyMs: callLatencyMs,
                succeeded: true,
                outcomeCode: 'POISON_PILL_ISOLATION'
              });
            } catch {
              // non-fatal
            }
          }
          return {
            recovered: false,
            partialQuickWinsPreserved: true,
            recoveredBy: 'POISON_PILL_ISOLATION',
            llmCallsUsed,
            hypothesesEvaluated,
            cleanCveIds: partialPreservation.cleanCveIds,
            breakingCveIds: partialPreservation.breakingCveIds,
            buildStatus: 'BUILD_PASSED_PARTIAL_QUICK_WINS',
            buildDetail: `Preserved ${partialPreservation.cleanCveIds.length} verified Quick Win(s) (${partialPreservation.cleanCveIds.join(', ')}); isolated breaking CVE(s) (${partialPreservation.breakingCveIds.join(', ')}) for human/deep-dive review.`,
            buildResult: partialPreservation.buildResult,
            trace,
            packet: currentPacket
          };
        }

        const extraSnapshotPaths = Array.isArray(hypothesis?.fileEdits)
          ? hypothesis.fileEdits.map((fe) => String(fe?.path || '').trim()).filter(Boolean)
          : [];
        const beforeTry = captureManifestSnapshot(repoDir, extraSnapshotPaths, repoMap);
        try {
          const changes = Array.isArray(hypothesis.changes)
            ? hypothesis.changes
            : hypothesis.packageKey && hypothesis.targetVersion
              ? [{ packageKey: hypothesis.packageKey, targetVersion: hypothesis.targetVersion }]
              : [];

          if (changes.length > 0 && adapter) {
            await applyVersionChangesViaAdapter({
              repoDir,
              adapter,
              changes,
              actionNote: `Inferential build recovery (${hypothesis.action}): ${hypothesis.rationale || ''}`
            });
          }

          if (hypothesis.action === RECOVERY_ACTIONS.SURGICAL_CALLSITE_FIX && Array.isArray(hypothesis.fileEdits)) {
            for (const fe of hypothesis.fileEdits) {
              const abs = path.join(repoDir, fe.path);
              if (!fs.existsSync(abs)) continue;
              const prev = fs.readFileSync(abs, 'utf8');
              if (fe.target && typeof fe.replacement === 'string' && prev.includes(fe.target)) {
                fs.writeFileSync(abs, prev.replace(fe.target, fe.replacement), 'utf8');
              }
            }
          }

          const probeRes = await buildProbe({ attempt: `stage-2-reasoner-${evalTag}`, recoveryAction: hypothesis.action });
          trace.push({
            stage: `STAGE_2_REASONER_${evalTag}`,
            hypothesis,
            passed: Boolean(probeRes?.passed),
            detail: probeRes?.passed
              ? `Inferential recovery succeeded (${hypothesis.action}).`
              : String(probeRes?.error || probeRes?.output || '').slice(0, 220)
          });

          if (probeRes?.passed) {
            batchRecovered = true;
            batchOutcomeCode = hypothesis.action;
            if (ledger && typeof ledger.recordLlmInvocation === 'function') {
              try {
                ledger.recordLlmInvocation({
                  applicationId: appName || path.basename(repoDir),
                  component: 'build_recovery',
                  modelTier: modelRouting.tier,
                  modelName: modelRouting.model,
                  passNumber: attempt,
                  escalated: modelRouting.escalated,
                  escalationReason: modelRouting.escalationReason,
                  promptTokens: rawResponse?.usage?.promptTokens ?? estimateTokensFromText(currentPacket.compactPromptDigest),
                  cachedTokens: rawResponse?.usage?.cachedTokens ?? 0,
                  completionTokens: rawResponse?.usage?.completionTokens ?? estimateTokensFromText(JSON.stringify(rawResponse)),
                  latencyMs: callLatencyMs,
                  succeeded: true,
                  outcomeCode: hypothesis.action
                });
              } catch {
                // non-fatal
              }
            }
            // Promote verified fix into SQLite FTS5 flywheel so future repos solve at 0 LLM tokens!
            if (changes.length > 0) {
              persistVerifiedRecoveryToFts5(
                { action: hypothesis.action, changes, rationale: hypothesis.rationale || '' },
                `Verified ${hypothesis.action} (${changes.map((c) => `${c.packageKey}@${c.targetVersion}`).join(', ')})`
              );
            }
            const updatedTargets = {};
            for (const ch of changes) {
              if (ch.cveId) updatedTargets[ch.cveId] = ch.targetVersion;
            }
            return {
              recovered: true,
              partialQuickWinsPreserved: false,
              recoveredBy: 'INFERENTIAL_REASONER_VERIFIED',
              recoveryAction: hypothesis.action,
              rationale: hypothesis.rationale || null,
              llmCallsUsed,
              hypothesesEvaluated,
              modelRouting,
              appliedChanges: changes,
              updatedTargetVersions: updatedTargets,
              buildStatus: 'BUILD_PASSED_AFTER_AGENT_RECOVERY',
              buildDetail: `Build recovered via bounded inferential reasoning (${hypothesis.action}: ${changes.map((c) => `${c.packageKey}@${c.targetVersion}`).join(', ') || 'surgical fix'}) in ${llmCallsUsed} LLM call(s) — verified by real build/tests and saved to FTS5 flywheel.`,
              buildResult: probeRes,
              trace,
              packet: currentPacket
            };
          }

          // Roll back failed hypothesis, persist to negative_repair_memory, and advance to next ranked hypothesis!
          restoreManifestSnapshot(repoDir, beforeTry);
          const errSnippet = String(probeRes?.error || probeRes?.output || '').slice(0, 300);
          recordNegativeAttempt(hypothesis, errSnippet || 'Build probe failed', 'BUILD_FAILED');
          attemptHistory.push({
            attempt: hypothesesEvaluated,
            hypothesis,
            passed: false,
            errorExcerpt: errSnippet
          });
          currentPacket = buildFailureReasoningPacket({
            repoDir,
            appName,
            ecosystem,
            buildOutput: String(probeRes?.output || initialOutput),
            buildError: String(probeRes?.error || initialError),
            buildLogPath: probeRes?.logPath || initialBuildResult?.logPath || null,
            appliedCves,
            nexusResultsByKey: enrichedNexusMap,
            fts5Hint,
            repoMap,
            minEolMonths,
            referenceDate,
            eolCatalog,
            attemptHistory,
            negativeRepairMemory: loadNegativeMemory(currentPacket.errorSignature?.signatureId)
          });
        } catch (err) {
          restoreManifestSnapshot(repoDir, beforeTry);
          recordNegativeAttempt(hypothesis, err.message, 'EXECUTION_ERROR');
          attemptHistory.push({ attempt: hypothesesEvaluated, hypothesis, passed: false, errorExcerpt: err.message });
          trace.push({ stage: `STAGE_2_REASONER_${evalTag}`, hypothesis, passed: false, detail: err.message });
        }
      }

      if (!batchRecovered) {
        if (ledger && typeof ledger.recordLlmInvocation === 'function') {
          try {
            ledger.recordLlmInvocation({
              applicationId: appName || path.basename(repoDir),
              component: 'build_recovery',
              modelTier: modelRouting.tier,
              modelName: modelRouting.model,
              passNumber: attempt,
              escalated: modelRouting.escalated,
              escalationReason: modelRouting.escalationReason,
              promptTokens: rawResponse?.usage?.promptTokens ?? estimateTokensFromText(currentPacket.compactPromptDigest),
              cachedTokens: rawResponse?.usage?.cachedTokens ?? 0,
              completionTokens: rawResponse?.usage?.completionTokens ?? estimateTokensFromText(JSON.stringify(rawResponse)),
              latencyMs: callLatencyMs,
              succeeded: false,
              outcomeCode: batchOutcomeCode
            });
          } catch {
            // non-fatal
          }
        }
        // Rebuild packet with updated negative memory for next LLM call (if budget remains)
        currentPacket = {
          ...currentPacket,
          attemptHistory: attemptHistory.slice(-3),
          negativeRepairMemory: loadNegativeMemory(currentPacket.errorSignature?.signatureId)
        };
      }
    }
  }

  // If full recovery failed, STILL preserve verified partial Quick Wins from Stage 0C rather than discarding the entire PR!
  if (partialPreservation) {
    restoreManifestSnapshot(repoDir, partialPreservation.cleanSnapshot);
    return {
      recovered: false,
      partialQuickWinsPreserved: true,
      recoveredBy: 'COMPUTATIONAL_POISON_PILL_ISOLATION',
      cleanCveIds: partialPreservation.cleanCveIds,
      breakingCveIds: partialPreservation.breakingCveIds,
      breakingDetails: partialPreservation.breakingDetails,
      buildStatus: 'BUILD_PASSED_PARTIAL_QUICK_WINS',
      buildDetail: `Isolated breaking CVE(s) (${partialPreservation.breakingCveIds.join(', ')}) and preserved ${partialPreservation.cleanCveIds.length} verified build-passing Quick Win(s) (${partialPreservation.cleanCveIds.join(', ')}).`,
      buildResult: partialPreservation.buildResult,
      bisectTelemetry,
      trace,
      packet: currentPacket
    };
  }

  return {
    recovered: false,
    partialQuickWinsPreserved: false,
    recoveredBy: null,
    buildStatus: currentPacket.quarantine?.quarantined ? 'BUILD_BLOCKED_QUARANTINE' : 'BUILD_FAILED',
    buildDetail: initialError || initialOutput.slice(0, 300) || 'Build failed after best-effort recovery.',
    bisectTelemetry,
    trace,
    packet: currentPacket
  };
}
