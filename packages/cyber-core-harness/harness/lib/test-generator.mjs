import fs from 'node:fs';
import path from 'node:path';
import { compactToolOutput } from './aci-logger.mjs';
import { queryMethodParamContext } from './code-graph-sqlite.mjs';
import { buildRepoMap, getCoverageMap, queryDependencySlice } from './repo-map.mjs';
import { TRACKS, getStateDir, loadState, normalizeRelPath, sealBaselineFiles } from './state-machine.mjs';
import { getEcosystemProfile } from './adapter-loader.mjs';
import {
  analyzeMajorUpgradeFailureModes,
  renderMajorUpgradeFailureModesMarkdown
} from './major-upgrade-failure-modes.mjs';
import {
  buildMethodParamTestRequirements,
  renderRepoSpecificTestBriefMarkdown,
  TESTING_PRINCIPLES
} from './test-principles.mjs';
import {
  buildTestConfidenceNarrative,
  computeArchitecturalImpact,
  renderArchitecturalImpactMarkdown,
  renderTestConfidenceMarkdown
} from './architectural-narrative.mjs';
import { mdTableRow, normalizeMarkdown } from './markdown-lint.mjs';

export const TEST_DIMENSIONS = Object.freeze({
  BOUNDARY_HAPPY_PATH: 'BOUNDARY_HAPPY_PATH',
  EDGE_AND_ERROR_CONTRACT: 'EDGE_AND_ERROR_CONTRACT',
  BREAKING_API_DELTA: 'BREAKING_API_DELTA',
  WIRE_CONTRACT_SEAM: 'WIRE_CONTRACT_SEAM',
  EXPLOIT_OR_REMOVAL_PROOF: 'EXPLOIT_OR_REMOVAL_PROOF',
  FRAMEWORK_BOOTSTRAP: 'FRAMEWORK_BOOTSTRAP'
});

function sanitizeId(str) {
  return String(str || 'Cve')
    .replace(/[^a-zA-Z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '');
}

function detectJavaBasePackage(repoDir, repoMap) {
  const javaFiles = (repoMap?.files || []).filter((f) => f.ext === '.java' && f.role !== 'test');
  let shortest = null;
  for (const f of javaFiles) {
    const abs = path.join(repoDir, f.path);
    if (!fs.existsSync(abs)) continue;
    const m = fs.readFileSync(abs, 'utf8').match(/^\s*package\s+([a-zA-Z0-9_.]+)\s*;/m);
    if (m) {
      const pkg = m[1];
      if (!shortest || pkg.length < shortest.length) shortest = pkg;
    }
  }
  return shortest || 'com.example.app';
}

function inspectJavaClassMetadata(repoDir, relPath) {
  const abs = path.join(repoDir, relPath);
  if (!fs.existsSync(abs)) return null;
  const src = fs.readFileSync(abs, 'utf8');
  const pkg = src.match(/^\s*package\s+([a-zA-Z0-9_.]+)\s*;/m)?.[1] || '';
  const className = src.match(/\bpublic\s+class\s+([A-Za-z0-9_]+)/)?.[1] || path.basename(relPath, '.java');
  const fqcn = pkg ? `${pkg}.${className}` : className;
  // Strip parameter annotations like @Value("...") before inspecting constructor signature
  const srcNoParamAnns = src.replace(/@[A-Za-z0-9_.]+\s*\([^)]*\)\s*/g, '');
  const ctorTakesString = new RegExp(`public\\s+${className}\\s*\\(\\s*String\\s+[a-zA-Z0-9_]+\\s*\\)`).test(
    srcNoParamAnns
  );
  const methods = [];
  for (const m of src.matchAll(/public\s+([A-Za-z0-9_<>,\[\]]+)\s+([a-z][A-Za-z0-9_]*)\s*\(([^)]*)\)/g)) {
    methods.push({ returnType: m[1], name: m[2], params: m[3].trim() });
  }
  const hasHttpClient = /HttpClient|GetMethod|PostMethod|RestTemplate|WebClient|HttpURLConnection/.test(src);
  const pathHint = src.match(/["'](\/[a-zA-Z0-9_/-]+)["']/)?.[1] || '/rates/';
  return { pkg, className, fqcn, ctorTakesString, methods, hasHttpClient, pathHint };
}

/**
 * Generates a structured, deterministic Test Case Matrix (test-plan.json + TEST_GENERATION_PLAN.md)
 * specifically designed to guarantee confidence before Major Version Upgrades (Track D)
 * or Removing/Replacing No-Remediation/EOL Libraries (Track E).
 */
export function generateTestPlan({
  repoDir,
  repoMap,
  ecosystem,
  track,
  finding,
  reachability = null,
  advisoryInfo = null,
  apiDiffReport = null,
  ontologySafety = null,
  bankApprovedAlt = null,
  reachabilityDossier = null,
  precomputedSlice = null,
  scanContext = null,
  precomputedArchitecturalImpact = null,
  precomputedTestExemplar = undefined,
  codeGraphPrebuilt = false
}) {
  const isRemovalOrNoFix =
    track === TRACKS.NO_FIX_REMEDIATION_PLAN || track === TRACKS.DEAD_DEPENDENCY_REMOVAL;
  const mode = isRemovalOrNoFix ? 'NO_FIX_LIBRARY_REMOVAL_CONFIDENCE' : 'MAJOR_UPGRADE_CONFIDENCE';

  const slice =
    precomputedSlice ||
    queryDependencySlice(repoMap, {
      repoDir,
      importPrefixes: finding.importPrefixes || [],
      symbolPatterns: finding.vulnerableSymbols || [],
      maxTokens: 1500,
      scanContext
    });

  const targetFiles = slice.callSites.map((s) => s.file);
  const coverageMap = getCoverageMap(repoMap, targetFiles);
  const architecturalImpact =
    precomputedArchitecturalImpact ||
    computeArchitecturalImpact({
      repoMap,
      slice,
      finding,
      track
    });
  const testCases = [];
  let tcSeq = 1;
  const nextId = () => `TC-${sanitizeId(finding.cveId)}-${String(tcSeq++).padStart(2, '0')}`;

  // 1. Boundary Happy-Path Parity
  if (slice.reachingEndpoints.length > 0) {
    for (const ep of slice.reachingEndpoints) {
      testCases.push({
        id: nextId(),
        dimension: TEST_DIMENSIONS.BOUNDARY_HAPPY_PATH,
        priority: 'P0',
        target: ep.endpoint,
        sourceFile: ep.file,
        objective: `Lock HTTP status, JSON schema, and domain values for ${ep.endpoint} via Golden Master snapshot (isolating external DB/network/file-system dependencies with mock objects returning predictable data and verifying call interactions).`,
        verificationOracle: 'Zero diff against sealed baseline Golden Master snapshot and verified mock interaction contracts.'
      });
    }
  } else {
    for (const f of targetFiles) {
      testCases.push({
        id: nextId(),
        dimension: TEST_DIMENSIONS.BOUNDARY_HAPPY_PATH,
        priority: 'P0',
        target: f,
        sourceFile: f,
        objective: `Lock direct public method return values on ${f} before touching ${finding.packageKey}, using mock objects for external DB/network/file-system collaborators while running real ${finding.packageKey}.`,
        verificationOracle: 'Exact return payload parity and verified mock collaborator interactions before and after change.'
      });
    }
  }

  // 2. Edge Cases & Malformed-Input Error Contracts
  testCases.push({
    id: nextId(),
    dimension: TEST_DIMENSIONS.EDGE_AND_ERROR_CONTRACT,
    priority: 'P0',
    target: targetFiles[0] || finding.packageKey,
    sourceFile: targetFiles[0] || null,
    objective: 'Verify null, blank, malformed payload, and non-2xx/exception error contracts remain unchanged.',
    verificationOracle: 'Same HTTP 4xx/5xx status or exception type before and after upgrade/removal.'
  });

  // 3. Track D Breaking-API Delta OR Track E Wire-Contract Seam Tests
  if (!isRemovalOrNoFix) {
    const breaking = [...(finding.breakingChanges || [])];
    if (apiDiffReport) {
      for (const line of String(apiDiffReport).split(/\r?\n/)) {
        if (line.trim()) breaking.push(line.trim());
      }
    }
    if (breaking.length === 0) {
      breaking.push(`Major version jump (${finding.installedVersion} -> ${finding.targetVersion}) behavioral compatibility`);
    }
    for (const delta of breaking) {
      testCases.push({
        id: nextId(),
        dimension: TEST_DIMENSIONS.BREAKING_API_DELTA,
        priority: 'P0',
        target: targetFiles[0] || finding.packageKey,
        sourceFile: targetFiles[0] || null,
        objective: `Validate breaking change compatibility: ${delta}`,
        verificationOracle: 'Compiles cleanly and preserves exact runtime semantics under upgraded major API.'
      });
    }
  } else {
    testCases.push({
      id: nextId(),
      dimension: TEST_DIMENSIONS.WIRE_CONTRACT_SEAM,
      priority: 'P0',
      target: targetFiles[0] || finding.packageKey,
      sourceFile: targetFiles[0] || null,
      objective: `Isolate external dependencies (DB, network API, file system) using mock objects and/or an offline loopback stub to lock outbound protocol/wire contracts (HTTP 200 body, call arguments/path/method, and non-200 error handling) so ${finding.packageKey} can be safely removed and replaced by ${(finding.recommendedAlternatives || ['standard library'])[0]}.`,
      verificationOracle: 'Identical request path, mock interaction assertions, response parsing, and error handling before & after library swap.'
    });
  }

  // 4. Security Exploit PoC (Track D) OR Post-Removal Absence Proof (Track E)
  testCases.push({
    id: nextId(),
    dimension: TEST_DIMENSIONS.EXPLOIT_OR_REMOVAL_PROOF,
    priority: 'P0',
    target: finding.cveId,
    sourceFile: targetFiles[0] || null,
    objective: isRemovalOrNoFix
      ? `Prove ${finding.packageKey} is completely removed from the runtime dependency/module graph after remediation (guarded by removal-verification flag).`
      : `Prove ${finding.cveId} attack vector is blocked offline after upgrading to ${finding.targetVersion} (guarded by exploit-verification flag).`,
    verificationOracle: isRemovalOrNoFix
      ? 'Runtime package/module import or class lookup fails post-removal.'
      : 'Exploit payload rejected / loopback canary receives 0 requests.'
  });

  // 5. Framework Bootstrap & Context Wiring
  testCases.push({
    id: nextId(),
    dimension: TEST_DIMENSIONS.FRAMEWORK_BOOTSTRAP,
    priority: 'P1',
    target: 'ApplicationContext',
    sourceFile: null,
    objective: `Verify full application context / entrypoint boots cleanly with zero linkage or resolution regressions after ${isRemovalOrNoFix ? 'removing' : 'upgrading'} ${finding.packageKey}.`,
    verificationOracle: 'Clean application startup with 0 unresolved modules or runtime linkage errors.'
  });

  const outDir = path.join(getStateDir(repoDir), 'evidence', finding.cveId);
  fs.mkdirSync(outDir, { recursive: true });
  const planJsonPath = path.join(outDir, 'test-plan.json');
  const planMdPath = path.join(outDir, 'TEST_GENERATION_PLAN.md');
  const testSpecPath = path.join(outDir, 'test-spec.json');
  const synthesisContextPath = path.join(outDir, 'test-synthesis-context.json');
  const synthesisBriefMdPath = path.join(outDir, 'TEST_SYNTHESIS_BRIEF.md');

  const testSpec = buildTestSpecPacket({
    repoDir,
    repoMap,
    ecosystem,
    finding,
    slice,
    targetFiles
  });
  fs.writeFileSync(testSpecPath, JSON.stringify(testSpec, null, 2) + '\n', 'utf8');

  const synthesisContext = buildTestSynthesisContext({
    repoDir,
    repoMap,
    ecosystem,
    track,
    mode,
    finding,
    reachability,
    advisoryInfo,
    apiDiffReport,
    slice,
    targetFiles,
    testSpec,
    testCases,
    coverageMap,
    ontologySafety,
    bankApprovedAlt,
    reachabilityDossier,
    precomputedTestExemplar,
    codeGraphPrebuilt
  });
  fs.writeFileSync(synthesisContextPath, JSON.stringify(synthesisContext, null, 2) + '\n', 'utf8');
  if (synthesisContext?.testingPrinciplesBrief) {
    const briefMd = renderRepoSpecificTestBriefMarkdown({
      brief: synthesisContext.testingPrinciplesBrief,
      methodParamContext: synthesisContext.methodParamContext,
      existingTestExemplar: synthesisContext.existingTestExemplar,
      majorUpgradeFailureModes: synthesisContext.majorUpgradeFailureModes
    });
    fs.writeFileSync(synthesisBriefMdPath, briefMd, 'utf8');
  }

  const plan = {
    schemaVersion: '2.1.0',
    generatedAt: new Date().toISOString(),
    cveId: finding.cveId,
    ecosystem,
    track,
    mode,
    packageKey: finding.packageKey,
    installedVersion: finding.installedVersion,
    targetVersion: finding.targetVersion || null,
    importPrefixes: finding.importPrefixes || [],
    recommendedAlternatives: finding.recommendedAlternatives || [],
    callSiteFiles: targetFiles,
    reachingEndpoints: slice.reachingEndpoints,
    baselineCoverageRatio: coverageMap.coverageRatio,
    architecturalImpact,
    testSpec,
    methodParamContext: synthesisContext.methodParamContext || null,
    majorUpgradeFailureModes: synthesisContext.majorUpgradeFailureModes || null,
    testingPrinciplesBrief: synthesisContext.testingPrinciplesBrief || null,
    synthesisContext,
    testCases,
    planJsonPath,
    planMdPath,
    testSpecPath,
    synthesisContextPath,
    synthesisBriefMdPath
  };

  const narrative = buildTestConfidenceNarrative({ plan, architecturalImpact });
  plan.testingPrinciples = narrative.principles;
  plan.confidenceNarrative = narrative;

  fs.writeFileSync(planJsonPath, JSON.stringify(plan, null, 2) + '\n', 'utf8');

  const md = [
    `# Automated Test Generation Plan — ${finding.cveId} (${mode})`,
    '',
    `- **Ecosystem:** \`${ecosystem}\``,
    `- **Package:** \`${finding.packageKey}@${finding.installedVersion}\` → \`${finding.targetVersion || 'REMOVE / REPLACE'}\``,
    `- **Track:** \`${track}\``,
    `- **Structural Blast Risk Tier:** **${architecturalImpact.riskTier}** (Score: ${architecturalImpact.structuralBlastScore})`,
    `- **Pre-Generation Call-Site Test Coverage:** **${Math.round(coverageMap.coverageRatio * 100)}%** (${coverageMap.coveredFiles.length}/${targetFiles.length} call-site files)`,
    `- **Generated Test Cases:** **${testCases.length}** across ${new Set(testCases.map((t) => t.dimension)).size} confidence dimensions`,
    '',
    '## Blast Radius & Code Paths Under Test',
    ...renderArchitecturalImpactMarkdown(architecturalImpact).slice(1),
    ...renderMajorUpgradeFailureModesMarkdown(synthesisContext.majorUpgradeFailureModes),
    ...renderTestConfidenceMarkdown(narrative),
    '## Confidence Test Matrix',
    '| ID | Priority | Dimension | Target | Objective | Verification Oracle |',
    '| :--- | :---: | :--- | :--- | :--- | :--- |',
    ...testCases.map((tc) =>
      mdTableRow([`\`${tc.id}\``, `**${tc.priority}**`, `\`${tc.dimension}\``, `\`${tc.target}\``, tc.objective, tc.verificationOracle])
    ),
    '',
    '## Recommended Execution Sequence',
    '1. Generate runnable test scaffold via `foss_test_gen` (`action: "scaffold"`).',
    '2. Run the generated tests against the **current unmodified baseline** to lock observable behavior.',
    '3. Verify readiness via `foss_test_gen` (`action: "confidence"`, threshold `>= 80%`) and seal baseline files (`foss_state seal-baseline`).',
    '4. Only then perform the major upgrade or EOL library removal/replacement and re-verify 100% pass.',
    ''
  ].join('\n');

  fs.writeFileSync(planMdPath, normalizeMarkdown(md), 'utf8');
  return plan;
}

/**
 * Computational Test-Contract Extractor: produces a compact, deterministic `test-spec.json`
 * containing exact discovered endpoints, call-site classes/methods, safe collaborators to mock,
 * and forbidden-to-mock target FOSS package prefixes so `@foss-test-architect` focuses strictly
 * on semantic domain assertions without guessing routes or mocking away the target library.
 */
export function buildTestSpecPacket({ repoDir, repoMap, ecosystem, finding, slice, targetFiles = [] } = {}) {
  const endpoints = (slice?.reachingEndpoints || []).map((e) => {
    const raw = String(e.endpoint || '').trim();
    const parts = raw.split(/\s+/);
    const method = parts.length >= 2 ? parts[0].toUpperCase() : 'GET';
    const routePath = parts.length >= 2 ? parts.slice(1).join(' ') : raw || '/';
    return { method, path: routePath, file: e.file || null };
  });

  const callSites = (targetFiles || []).slice(0, 8).map((rel) => {
    const meta = ecosystem?.startsWith('java') ? inspectJavaClassMetadata(repoDir, rel) : null;
    return {
      file: rel,
      className: meta?.className || path.basename(rel, path.extname(rel)),
      fqcn: meta?.fqcn || null,
      methods: (meta?.methods || []).slice(0, 8).map((m) => `${m.name}(${m.params})`)
    };
  });

  const pkgShort = String(finding?.packageKey || '')
    .split(':')
    .pop()
    ?.replace(/^@[^/]+\//, '');
  const forbiddenMockPrefixes = Array.from(
    new Set([...(finding?.importPrefixes || []), finding?.packageKey, pkgShort].filter(Boolean))
  );

  return {
    schemaVersion: '1.0',
    cveId: finding?.cveId || null,
    ecosystem: ecosystem || null,
    packageKey: finding?.packageKey || null,
    installedVersion: finding?.installedVersion || null,
    targetVersion: finding?.targetVersion || null,
    endpoints,
    callSites,
    forbiddenMockPrefixes,
    mockIsolationPolicy:
      'Mock ONLY external collaborators (databases, HTTP APIs, message brokers, file systems). NEVER mock the target FOSS package under upgrade/removal (GR-010).'
  };
}

/**
 * Deterministically extracts 1 compact, high-signal existing test file from the repository itself
 * (excluding generated confidence scaffolds) so `@foss-test-architect` automatically matches the repo's
 * real test framework, imports, mock conventions, and fixtures across ANY programming language.
 */
export function extractExistingTestExemplar(repoDir, repoMap, { maxChars = 1800 } = {}) {
  const candidates = (repoMap?.files || []).filter(
    (f) => f.role === 'test' && !/ConfidenceTest|confidence\.test|_confidence_(?:test|spec)/i.test(f.path)
  );
  if (candidates.length === 0) return null;

  let best = null;
  let bestScore = -1;
  for (const cand of candidates) {
    const abs = path.join(repoDir, cand.path);
    if (!fs.existsSync(abs) || !fs.statSync(abs).isFile()) continue;
    const raw = fs.readFileSync(abs, 'utf8');
    if (raw.trim().length < 25) continue;
    let score = 0;
    if (/@SpringBootTest|MockMvc|WebMvcTest|TestClient|supertest|vitest|jest|pytest|httptest|Xunit/i.test(raw)) score += 5;
    if (/Mockito|@Mock|vi\.mock|jest\.mock|unittest\.mock|mocker\.patch|MagicMock|HttpServer\.create|WireMock/i.test(raw)) score += 4;
    if (/assert|expect\s*\(/i.test(raw)) score += 2;
    if (raw.length >= 120 && raw.length <= 4500) score += 2;
    if (score > bestScore) {
      bestScore = score;
      best = { file: cand.path, raw };
    }
  }
  if (!best) return null;

  const detectedMockTools = [];
  if (/Mockito|@Mock(?:Bean)?\b/.test(best.raw)) detectedMockTools.push('Mockito');
  if (/\bvi\.(?:mock|fn|spyOn)\b/.test(best.raw)) detectedMockTools.push('Vitest vi.mock');
  if (/\bjest\.(?:mock|fn|spyOn)\b/.test(best.raw)) detectedMockTools.push('Jest');
  if (/unittest\.mock|MagicMock|mocker\.patch|@patch/.test(best.raw)) detectedMockTools.push('Python unittest.mock/pytest-mock');
  if (/HttpServer\.create|httptest\.NewServer|WireMock|MockWebServer/.test(best.raw)) detectedMockTools.push('Loopback HTTP stub');

  let detectedFramework = 'native';
  if (/@SpringBootTest|org\.junit\.jupiter/.test(best.raw)) detectedFramework = 'JUnit 5 / Spring Boot';
  else if (/from ['"]vitest['"]/.test(best.raw)) detectedFramework = 'Vitest';
  else if (/from ['"]@jest|jest\./.test(best.raw)) detectedFramework = 'Jest';
  else if (/import pytest|def test_/.test(best.raw)) detectedFramework = 'pytest';
  else if (/package\s+\w+[\s\S]*testing\.T/.test(best.raw)) detectedFramework = 'Go testing';
  else if (/using Xunit|\[Fact\]/.test(best.raw)) detectedFramework = 'xUnit';

  return {
    file: best.file,
    detectedFramework,
    detectedMockTools,
    snippet: best.raw.slice(0, maxChars)
  };
}

/**
 * Selective trigger gate (Thoughtworks Token Discipline):
 * Fires inferential test synthesis ONLY where it yields high ROI (Track D major upgrades,
 * Track E no-fix/EOL removal, or uncovered high-risk Track C call sites) — 0 LLM tokens for
 * Track A OpenVEX, Track B dead removals, and already well-covered Track C minor bumps!
 */
export function shouldSynthesizeTests({ track, baselineCoverageRatio = 0, severity = null, kev = false } = {}) {
  if (track === TRACKS.MAJOR_UPGRADE_DEEP_DIVE) {
    return { needed: true, reason: 'TRACK_D_MAJOR_UPGRADE' };
  }
  if (track === TRACKS.NO_FIX_REMEDIATION_PLAN) {
    return { needed: true, reason: 'TRACK_E_NO_FIX_REMOVAL_OR_SEAM' };
  }
  const sev = String(severity || '').toUpperCase();
  if (
    track === TRACKS.MINOR_OR_PATCH_UPGRADE &&
    Number(baselineCoverageRatio || 0) === 0 &&
    (Boolean(kev) || sev === 'CRITICAL' || sev === 'HIGH')
  ) {
    return { needed: true, reason: 'UNCOVERED_HIGH_RISK_TRACK_C' };
  }
  return { needed: false, reason: 'SKIP_ZERO_TOKEN_ALREADY_COVERED_OR_LOW_RISK' };
}

/**
 * Assembles the rich, bounded Computational Test Synthesis Context (`test-synthesis-context.json`,
 * <= 3,000 tokens) combining exact call-site code slices, discovered routes/DTOs, 1 existing repo
 * test exemplar, CVE/CWE/ontology exploit mechanics, breaking API notes, forbiddenMockPrefixes,
 * and any confirmed attack path from Layer 3.5 Semantic Reachability Triage.
 */
export function buildTestSynthesisContext({
  repoDir,
  repoMap,
  ecosystem,
  track,
  mode,
  finding,
  reachability = null,
  advisoryInfo = null,
  apiDiffReport = null,
  slice,
  targetFiles = [],
  testSpec = null,
  testCases = [],
  coverageMap = null,
  ontologySafety = null,
  bankApprovedAlt = null,
  reachabilityDossier = null,
  precomputedTestExemplar = undefined,
  codeGraphPrebuilt = false
} = {}) {
  const trigger = shouldSynthesizeTests({
    track,
    baselineCoverageRatio: coverageMap?.coverageRatio ?? 0,
    severity: finding?.severity,
    kev: finding?.kev
  });

  const existingTestExemplar =
    precomputedTestExemplar !== undefined
      ? precomputedTestExemplar
      : extractExistingTestExemplar(repoDir, repoMap, { maxChars: 1600 });

  // Query per-repo SQLite Code Knowledge Graph down to exact library -> class -> method -> parameter -> return-value usage level!
  let methodParamContext = null;
  try {
    if (repoDir && fs.existsSync(repoDir)) {
      methodParamContext = queryMethodParamContext(repoDir, {
        packageKey: finding?.packageKey || null,
        importPrefixes: finding?.importPrefixes || [],
        symbolPatterns: finding?.vulnerableSymbols || [],
        cveId: finding?.cveId || null,
        ecosystem: ecosystem || repoMap?.ecosystem || 'unknown',
        maxCallSites: 10,
        maxTokens: 3200,
        ensureBuilt: !codeGraphPrebuilt
      });
    }
  } catch {
    methodParamContext = null;
  }

  // Exact enclosing method snippets from code-graph.sqlite showing methods, arguments, AND downstream return-value usage!
  const callSiteCodeSlices = [];
  if (methodParamContext?.callSiteGraph?.length > 0) {
    const seenFiles = new Set();
    for (const site of methodParamContext.callSiteGraph.slice(0, 6)) {
      const k = `${site.file}:${site.enclosingMethod?.startLine || site.line}:${site.invocation?.libraryMethod}`;
      if (seenFiles.has(k)) continue;
      seenFiles.add(k);
      const ru = site.invocation?.returnUsage || {};
      callSiteCodeSlices.push({
        file: site.file,
        line: site.line,
        enclosingMethod: site.enclosingMethod?.signature || site.enclosingMethod?.fqcn || null,
        enclosingParams: site.enclosingMethod?.params || [],
        entryChains: site.entryChains || [],
        libraryCall: `${site.invocation?.libraryClass}.${site.invocation?.libraryMethod}`,
        exactCallText: site.invocation?.exactCallText || null,
        args: site.invocation?.args || [],
        optionKeys: site.invocation?.optionKeys || [],
        returnBinding: site.invocation?.returnBinding || null,
        returnUsage: {
          bindingVar: ru.bindingVar || null,
          destructuredVars: ru.destructuredVars || [],
          returnedDirectly: Boolean(ru.returnedDirectly),
          inlineChainedCalls: ru.inlineChainedCalls || [],
          usageKinds: ru.usageKinds || [],
          accessedKeysOrProps: ru.accessedKeysOrProps || [],
          expectedTypes: ru.expectedTypes || [],
          nullGuards: ru.nullGuards || [],
          downstreamLines: ru.downstreamLines || [],
          callerUsageSnippets: ru.callerUsageSnippets || []
        },
        caughtExceptions: site.invocation?.caughtExceptions || [],
        branchGuards: site.invocation?.branchGuards || [],
        dtoSchemas: site.dtoSchemas || [],
        diCollaboratorsToMock: site.diCollaboratorsToMock || [],
        snippet: String(site.enclosingMethod?.body || site.invocation?.exactCallText || '').slice(0, 2200)
      });
    }
  } else if (Array.isArray(slice?.snippets) && slice.snippets.length > 0) {
    // Fallback to repo-map enclosing-block snippets (NEVER naive byte-0 header truncation!)
    for (const sn of slice.snippets.slice(0, 4)) {
      callSiteCodeSlices.push({
        file: sn.file,
        line: sn.startLine || 1,
        endLine: sn.endLine || sn.startLine || 1,
        snippet: String(sn.body || '').slice(0, 1800)
      });
    }
  } else {
    for (const rel of (targetFiles || []).slice(0, 3)) {
      const abs = path.join(repoDir, rel);
      if (!fs.existsSync(abs) || !fs.statSync(abs).isFile()) continue;
      const raw = fs.readFileSync(abs, 'utf8');
      callSiteCodeSlices.push({
        file: rel,
        totalLines: raw.split(/\r?\n/).length,
        snippet: raw.slice(0, 1600)
      });
    }
  }

  const confirmedAttackPath =
    reachabilityDossier?.verified && reachabilityDossier?.verdict === 'CONFIRMED_EXPLOITABLE'
      ? reachabilityDossier.attackPath || null
      : null;

  const combinedBreakingChanges = Array.from(
    new Set([
      ...(finding?.breakingChanges || []),
      ...(apiDiffReport
        ? String(apiDiffReport)
            .split(/\r?\n/)
            .map((l) => l.trim())
            .filter(Boolean)
        : [])
    ])
  );

  const cweId = finding?.iqDetail?.cwe || advisoryInfo?.cweId || finding?.cweId || null;
  const cveDescription =
    finding?.iqDetail?.description ||
    advisoryInfo?.summary ||
    finding?.summary ||
    null;

  // Deep library major-version upgrade failure-mode analysis intersected with THIS repo's exact call sites & return consumers!
  const majorUpgradeFailureModes = analyzeMajorUpgradeFailureModes({
    packageKey: finding?.packageKey || '',
    installedVersion: finding?.installedVersion || null,
    targetVersion: finding?.targetVersion || null,
    ecosystem: ecosystem || repoMap?.ecosystem || 'unknown',
    track,
    cveId: finding?.cveId || null,
    cweId,
    cveDescription,
    breakingChanges: combinedBreakingChanges,
    methodParamContext,
    reachability
  });

  const spec = testSpec || buildTestSpecPacket({ repoDir, repoMap, ecosystem, finding, slice, targetFiles });
  const requiredDimensions = Array.from(new Set((testCases || []).map((tc) => tc.dimension)));
  const testingPrinciplesBrief = buildMethodParamTestRequirements({
    cveId: finding?.cveId || null,
    packageKey: finding?.packageKey || null,
    installedVersion: finding?.installedVersion || null,
    targetVersion: finding?.targetVersion || null,
    track,
    severity: finding?.severity || null,
    kev: Boolean(finding?.kev || advisoryInfo?.kev),
    cweId,
    cveDescription,
    breakingChanges: combinedBreakingChanges,
    methodParamContext,
    majorUpgradeFailureModes,
    baselineCoverageRatio: coverageMap?.coverageRatio ?? 0,
    reachabilityDossier,
    bankApprovedAlt
  });

  const cveReportContext = {
    cveId: finding?.cveId || null,
    packageKey: finding?.packageKey || null,
    installedVersion: finding?.installedVersion || null,
    targetVersion: finding?.targetVersion || null,
    fixedVersions: finding?.fixedVersions || advisoryInfo?.fixedVersions || [],
    track,
    mode,
    severity: finding?.severity || advisoryInfo?.severity || null,
    cvss: finding?.cvss ?? advisoryInfo?.cvss ?? finding?.iqDetail?.cvss ?? null,
    kev: Boolean(finding?.kev || advisoryInfo?.kev),
    epss: finding?.epss ?? advisoryInfo?.epss ?? null,
    cweId,
    cveDescription,
    advisorySource: advisoryInfo?.source || finding?.advisorySource || null,
    advisoryReferences: (advisoryInfo?.references || finding?.references || []).slice(0, 5),
    sonatypeIqReportUrl: finding?.sonatypeIqReport || finding?.iqReportUrl || null,
    iqThreatLevel: finding?.iqDetail?.threatLevel ?? null,
    iqPolicyActions: finding?.iqDetail?.policyActions || [],
    iqRecommendedVersions: finding?.iqDetail?.recommendedVersions || [],
    vulnerableSymbols: finding?.vulnerableSymbols || [],
    reachabilityStatus: reachability?.status || null,
    reachabilityEvidence: (reachability?.evidence || []).slice(0, 5),
    breakingChanges: combinedBreakingChanges,
    recommendedAlternatives: finding?.recommendedAlternatives || []
  };

  // Build concise inline return-value & code-snippet digest lines so the LLM receives exact repo call sites,
  // arguments, return-value downstream usage, CVE context, and major-upgrade failure modes on Turn 1!
  const inlineSiteLines = callSiteCodeSlices.slice(0, 3).flatMap((cs, idx) => {
    const argStr = (cs.args || []).map((a) => `${a.expr} (${a.inferredKind})`).join(', ') || 'none';
    const ru = cs.returnUsage || {};
    const retUsageParts = [
      cs.returnBinding ? `binding=${cs.returnBinding}` : null,
      ru.accessedKeysOrProps?.length ? `accessedKeys=[${ru.accessedKeysOrProps.join(', ')}]` : null,
      ru.expectedTypes?.length ? `expectedTypes=[${ru.expectedTypes.join(', ')}]` : null,
      ru.usageKinds?.length ? `usage=[${ru.usageKinds.join(', ')}]` : null
    ].filter(Boolean);
    const downstreamText = (ru.downstreamLines || [])
      .slice(0, 3)
      .map((d) => `    -> L${d.line} [${(d.usageKinds || []).join(',')}]: ${d.code}`)
      .join('\n');
    const callerText = (ru.callerUsageSnippets || [])
      .slice(0, 1)
      .map((c) => `    -> Caller ${c.callerFqcn} (${c.file}): ${String(c.excerpt || '').replace(/\s+/g, ' ').slice(0, 220)}`)
      .join('\n');
    return [
      `  Site #${idx + 1}: ${cs.file}:${cs.line} in ${cs.enclosingMethod || cs.file}`,
      `    Call: ${cs.exactCallText || cs.libraryCall || 'see snippet'} | Args: ${argStr}${cs.optionKeys?.length ? ` | Options: [${cs.optionKeys.join(', ')}]` : ''}`,
      ...(retUsageParts.length ? [`    Return Usage: ${retUsageParts.join(' ; ')}`] : []),
      ...(downstreamText ? [downstreamText] : []),
      ...(callerText ? [callerText] : []),
      ...(cs.snippet ? [`    Repo Snippet:\n${String(cs.snippet).split(/\r?\n/).slice(0, 14).map((l) => `      ${l}`).join('\n')}`] : [])
    ];
  });

  const inlineFailureModes = (majorUpgradeFailureModes?.failureModes || [])
    .slice(0, 5)
    .map(
      (fm) =>
        `  - [${fm.code} | ${fm.category} | ${fm.severity}] (${(fm.requiredSotaTestPatterns || []).join(',')}) ${fm.concreteFailureMechanism.slice(0, 210)} | Assert: ${(fm.mustAssert || [])[0] || ''}`
    );

  // 3-Zone KV-Cache-Friendly Prompt Digest (Zone 1 Static Rules -> Zone 2 CVE & Library Failure Modes -> Zone 3 Repo Call Sites & Return Usage)
  const compactPromptDigest = [
    '[AGENTIC TEST SYNTHESIS RULES — STATIC PREFIX]',
    'Hard Rules: NEVER emit generic templates, hardcoded demo values, or placeholder assertions (GR-010v2 / P3).',
    'Ground EVERY test in: (1) the exact original repo method signature & arguments passed into the library, (2) how downstream code consumes the return value (keys, casts, null guards, caller contracts), (3) every matched major-version upgrade failure mode, and (4) the CVE exploit/removal proof (P10).',
    'Mock ONLY external collaborators (diCollaboratorsToMock: DB, HTTP, MQ, FS). NEVER mock forbiddenMockPrefixes (P2 / GR-010v2). Pass baseline execution + GR-010v2 + P12 compile-safe call-site mutant check before sealing (GR-002).',
    '',
    `[CVE REPORT & UPGRADE FAILURE-MODE CONTEXT | ${finding?.cveId} | ${track} | trigger=${trigger.reason}]`,
    `Package: ${finding?.packageKey}@${finding?.installedVersion} -> ${finding?.targetVersion || 'REMOVE / REPLACE'} (${ecosystem}) | Severity: ${cveReportContext.severity || 'UNKNOWN'}${cveReportContext.cvss != null ? ` (CVSS ${cveReportContext.cvss})` : ''}${cveReportContext.kev ? ' [CISA KEV]' : ''}${cveReportContext.epss != null ? ` | EPSS ${(Number(cveReportContext.epss) * 100).toFixed(1)}%` : ''}${cweId ? ` | ${cweId}` : ''}`,
    ...(cveDescription ? [`CVE Summary: ${String(cveDescription).slice(0, 360)}`] : []),
    ...(cveReportContext.sonatypeIqReportUrl ? [`Sonatype IQ Report: ${cveReportContext.sonatypeIqReportUrl}${cveReportContext.iqPolicyActions.length ? ` (Policy: ${cveReportContext.iqPolicyActions.join(', ')})` : ''}`] : []),
    ...(ontologySafety?.weaknessClass ? [`Ontology Weakness & D3FEND: ${ontologySafety.weaknessClass}${ontologySafety.d3fendCountermeasure ? ` | ${ontologySafety.d3fendCountermeasure}` : ''}`] : []),
    ...(bankApprovedAlt?.approvedPkg
      ? [
          `${bankApprovedAlt.verifiedInNexus ? 'Nexus-Verified Replacement (Golden Source)' : 'Confluence SOP Replacement Hint (Verify in Nexus)'}: ${bankApprovedAlt.approvedPkg}${bankApprovedAlt.goldenVersion && bankApprovedAlt.goldenVersion !== 'runtime-stdlib' ? `@${bankApprovedAlt.goldenVersion}` : ''}`
        ]
      : []),
    ...(confirmedAttackPath
      ? [`Confirmed Attack Path (Layer 3.5): ${confirmedAttackPath.entryPoint || '?'} -> ${confirmedAttackPath.sinkCall || '?'} (payload hint: ${confirmedAttackPath.suggestedOfflineExploitPayload || 'see dossier'})`]
      : []),
    ...(inlineFailureModes.length ? [`Major-Version Upgrade Failure Modes to Guard (${majorUpgradeFailureModes.totalFailureModes}):`, ...inlineFailureModes] : []),
    '',
    '[REPO-SPECIFIC CALL SITES, PARAMETERS, RETURN-VALUE USAGE & EXEMPLAR]',
    `Call-Site Files: ${(targetFiles || []).slice(0, 4).join(', ') || 'none'}`,
    ...(methodParamContext?.distinctLibraryMethods?.length
      ? [`Exact Library Methods Invoked: ${methodParamContext.distinctLibraryMethods.slice(0, 6).join(', ')}`]
      : []),
    ...(methodParamContext?.diCollaboratorsToMock?.length
      ? [`Safe Collaborators to Mock: ${methodParamContext.diCollaboratorsToMock.slice(0, 5).map((d) => `${d.fieldType} ${d.fieldName}`).join(', ')}`]
      : []),
    `Discovered Endpoints: ${(spec.endpoints || []).slice(0, 4).map((e) => `${e.method} ${e.path}`).join(', ') || 'service boundary only'}`,
    `Existing Repo Test Style: ${existingTestExemplar ? `${existingTestExemplar.file} (${existingTestExemplar.detectedFramework}; mocks: ${existingTestExemplar.detectedMockTools.join(', ') || 'none'})` : 'none detected — follow idiomatic framework conventions'}`,
    `Testing Principles Required (${testingPrinciplesBrief.principleCodes.length}): ${testingPrinciplesBrief.principleCodes.join(', ')}${testingPrinciplesBrief.requiresMutationCheck ? ' [MUTATION_GATE P12 REQUIRED]' : ''}`,
    `Required Dimensions: ${requiredDimensions.join(', ')}`,
    `FORBIDDEN to Mock (GR-010): ${(spec.forbiddenMockPrefixes || []).join(', ')}`,
    ...(inlineSiteLines.length ? ['Original Repo Code & Return-Value Usage:', ...inlineSiteLines] : [])
  ].join('\n');

  return {
    schemaVersion: '2.1.0',
    trigger,
    cve: cveReportContext,
    cveReport: cveReportContext,
    ontologySafety: ontologySafety || null,
    bankApprovedAlt: bankApprovedAlt || null,
    confirmedAttackPath,
    methodParamContext,
    majorUpgradeFailureModes,
    testingPrinciplesBrief,
    testSpec: spec,
    callSiteCodeSlices,
    existingTestExemplar,
    requiredDimensions,
    testQualityRules: [
      'NEVER use generic scaffold patterns, hardcoded demo routes, or constant CVE string assertions (GR-010v2 / P3).',
      'Ground every test in the exact call-site method, invoked library method, parameter domain, option keys, return-value downstream consumers, DTO schemas, and branch/exception paths from methodParamContext.',
      'Cover every matched major-version upgrade failure mode (silent defaults, return-type drift, exception shifts, security hardening, transitive linkage).',
      'Write idiomatic tests matching existingTestExemplar conventions (P11).',
      'Mock ONLY external collaborators (diCollaboratorsToMock: DB, HTTP, MQ, FS). NEVER mock forbiddenMockPrefixes (P2 / GR-010v2).',
      'Tests must execute green on unmodified baseline AND kill >= 1 compile-safe call-site mutant on high-risk tracks before sealing (P6 / P12 / GR-002).'
    ],
    compactPromptDigest,
    generatedAt: new Date().toISOString()
  };
}

function parseFirstEndpointForScaffold(plan) {
  const first = plan?.testSpec?.endpoints?.[0] || null;
  if (first?.path) {
    const m = String(first.method || 'GET').toLowerCase();
    const builder = ['get', 'post', 'put', 'delete', 'patch'].includes(m) ? m : 'get';
    const cleanPath = String(first.path).replace(/\{[^}]+\}/g, 'test-id');
    return { method: builder, path: cleanPath };
  }
  const rawEp = plan?.reachingEndpoints?.[0]?.endpoint || '';
  if (rawEp) {
    const parts = rawEp.trim().split(/\s+/);
    const m = parts.length >= 2 ? parts[0].toLowerCase() : 'get';
    const builder = ['get', 'post', 'put', 'delete', 'patch'].includes(m) ? m : 'get';
    const cleanPath = (parts.length >= 2 ? parts[1] : parts[0]).replace(/\{[^}]+\}/g, 'test-id');
    return { method: builder, path: cleanPath };
  }
  return null;
}

function renderJavaMajorUpgradeScaffold({ basePkg, className, plan }) {
  const endpointComment = (plan.reachingEndpoints || [])
    .map((e) => ` * - ${e.endpoint} (${e.file})`)
    .join('\n');
  const ep = parseFirstEndpointForScaffold(plan);
  const cveConst = sanitizeId(plan.cveId);
  const httpMethodImport = ep
    ? `import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.${ep.method};`
    : `import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;`;
  const edgeTestBody = ep
    ? ep.method === 'post' || ep.method === 'put' || ep.method === 'patch'
      ? `        mockMvc.perform(${ep.method}("${ep.path}")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().is4xxClientError());`
      : `        mockMvc.perform(${ep.method}("${ep.path}"))
                .andExpect(status().is2xxSuccessful());`
    : `        // No HTTP controller route detected for this CVE; assert service boundary error contract directly.
        assertNotNull(mockMvc, "Spring MockMvc context must initialize cleanly");`;

  return `package ${basePkg};

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.fail;
${httpMethodImport}
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Generated Major-Upgrade Confidence Test Scaffold for ${plan.cveId}
 * Package: ${plan.packageKey} (${plan.installedVersion} -> ${plan.targetVersion || 'TARGET'})
 *
 * Covered Endpoints (extracted dynamically from repo-map / test-spec.json):
${endpointComment || ' * - Application context & service boundary'}
 *
 * Dimensions: BOUNDARY_HAPPY_PATH, EDGE_AND_ERROR_CONTRACT, BREAKING_API_DELTA, EXPLOIT_OR_REMOVAL_PROOF, FRAMEWORK_BOOTSTRAP
 */
@SpringBootTest
@AutoConfigureMockMvc
class ${className} {

    private static final String TARGET_CVE = "${plan.cveId}";

    @Autowired
    private MockMvc mockMvc;

    @Test
    void frameworkBootstrap_contextLoadsWithTargetDependency() {
        assertNotNull(mockMvc, "Spring MockMvc context must initialize cleanly for " + TARGET_CVE);
    }

    @Test
    void edgeAndErrorContract_discoveredBoundaryRejectsMalformedInput() throws Exception {
${edgeTestBody}
    }

    @Test
    void exploitOrRemovalProof_${cveConst}() {
        boolean verifyExploit = Boolean.parseBoolean(System.getProperty("foss.verify.exploits", "false"));
        if (verifyExploit) {
            fail("UNIMPLEMENTED_EXPLOIT_PROOF: Replace stub with concrete offline exploit regression check for " + TARGET_CVE);
        }
    }
}
`;
}

function renderJavaRemovalScaffold({ basePkg, className, plan, targetMeta }) {
  const importLine = targetMeta?.fqcn ? `import ${targetMeta.fqcn};\n` : '';
  const targetCls = targetMeta?.className || 'TargetClient';
  const method = targetMeta?.methods?.[0]?.name || 'fetchRawRateQuote';
  const removedClassToProbe = plan.importPrefixes?.[0]
    ? `${plan.importPrefixes[0]}.HttpClient`
    : 'org.apache.commons.httpclient.HttpClient';

  if (targetMeta?.hasHttpClient && targetMeta?.ctorTakesString) {
    return `package ${basePkg};

${importLine}import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Generated Library-Removal Confidence Test Suite for ${plan.cveId}
 * EOL / No-Fix Package: ${plan.packageKey}@${plan.installedVersion}
 * Recommended Replacement: ${(plan.recommendedAlternatives || ['java.net.http.HttpClient'])[0]}
 *
 * Dimensions: BOUNDARY_HAPPY_PATH, EDGE_AND_ERROR_CONTRACT, WIRE_CONTRACT_SEAM, EXPLOIT_OR_REMOVAL_PROOF, FRAMEWORK_BOOTSTRAP
 * Run BEFORE removal to lock exact wire behavior, then re-run with -Dfoss.verify.removed=true AFTER removing ${plan.packageKey}.
 */
class ${className} {

    @Test
    void wireContractSeam_http200ReturnsExactBodyAndRequestPath() throws Exception {
        AtomicReference<String> capturedPath = new AtomicReference<>();
        AtomicReference<String> capturedMethod = new AtomicReference<>();
        HttpServer stub = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        stub.createContext("/", exchange -> {
            capturedPath.set(exchange.getRequestURI().getPath());
            capturedMethod.set(exchange.getRequestMethod());
            byte[] body = "{\\"currency\\":\\"USD\\",\\"rate\\":0.1280}".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        stub.start();
        try {
            String baseUrl = "http://127.0.0.1:" + stub.getAddress().getPort();
            ${targetCls} client = new ${targetCls}(baseUrl);
            String response = client.${method}("USD");
            assertEquals("GET", capturedMethod.get());
            assertTrue(capturedPath.get().endsWith("/USD"), "Unexpected request path: " + capturedPath.get());
            assertEquals("{\\"currency\\":\\"USD\\",\\"rate\\":0.1280}", response);
        } finally {
            stub.stop(0);
        }
    }

    @Test
    void edgeAndErrorContract_non200StatusThrowsIOException() throws Exception {
        HttpServer stub = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        stub.createContext("/", exchange -> {
            byte[] body = "upstream error".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(503, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        stub.start();
        try {
            String baseUrl = "http://127.0.0.1:" + stub.getAddress().getPort();
            ${targetCls} client = new ${targetCls}(baseUrl);
            IOException ex = assertThrows(IOException.class, () -> client.${method}("USD"));
            assertTrue(ex.getMessage().contains("503"), "Expected HTTP 503 error detail, got: " + ex.getMessage());
        } finally {
            stub.stop(0);
        }
    }

    @Test
    void exploitOrRemovalProof_eolLibraryAbsentFromClasspathAfterRemoval() throws Exception {
        boolean verifyRemoved = Boolean.parseBoolean(System.getProperty("foss.verify.removed", "false"));
        if (verifyRemoved) {
            assertThrows(
                    ClassNotFoundException.class,
                    () -> Class.forName("${removedClassToProbe}"),
                    "EOL library ${plan.packageKey} MUST NOT remain on runtime classpath after removal"
            );
        } else {
            assertNotNull(
                    Class.forName("${removedClassToProbe}"),
                    "Baseline lock mode expects legacy library ${plan.packageKey} present before removal"
            );
        }
    }
}
`;
  }

  return `package ${basePkg};

import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Generated Library-Removal Confidence Test Suite for ${plan.cveId} (${plan.packageKey}@${plan.installedVersion}).
 * Dimensions: BOUNDARY_HAPPY_PATH, EDGE_AND_ERROR_CONTRACT, WIRE_CONTRACT_SEAM, EXPLOIT_OR_REMOVAL_PROOF, FRAMEWORK_BOOTSTRAP
 */
class ${className} {

    @Test
    void exploitOrRemovalProof_eolLibraryAbsentFromClasspathAfterRemoval() throws Exception {
        boolean verifyRemoved = Boolean.parseBoolean(System.getProperty("foss.verify.removed", "false"));
        if (verifyRemoved) {
            assertThrows(ClassNotFoundException.class, () -> Class.forName("${removedClassToProbe}"));
        } else {
            assertNotNull(Class.forName("${removedClassToProbe}"), "Baseline expects ${plan.packageKey} present before removal");
        }
    }
}
`;
}

function renderPolyglotScaffold(ecosystem, plan, repoDir = null) {
  const idSlug = sanitizeId(plan.cveId);
  if (ecosystem === 'node-npm') {
    let usesVitest = false;
    if (repoDir && fs.existsSync(path.join(repoDir, 'package.json'))) {
      try {
        const pkg = JSON.parse(fs.readFileSync(path.join(repoDir, 'package.json'), 'utf8'));
        usesVitest = Boolean(pkg.devDependencies?.vitest || pkg.dependencies?.vitest);
      } catch {
        usesVitest = false;
      }
    }
    if (usesVitest) {
      const isRemoval = plan.mode === 'NO_FIX_LIBRARY_REMOVAL_CONFIDENCE';
      const firstCallSite = plan.callSiteFiles?.[0] || 'src/index.js';
      return {
        fileName: `${idSlug}.confidence.test.js`,
        testSubdir: 'src/__tests__',
        code: `import { describe, it, expect } from 'vitest';

// Generated Vitest Confidence Test Scaffold for ${plan.cveId} (${plan.packageKey}@${plan.installedVersion})
// Mode: ${plan.mode} | Synthesize real domain assertions from test-synthesis-context.json before sealing (GR-010).
// Target Call Site: ${firstCallSite}

const TARGET_CVE = '${plan.cveId}';

describe(\`\${TARGET_CVE} confidence suite (${plan.packageKey})\`, () => {
  it('post-remediation ${isRemoval ? 'clean-removal' : 'exploit-regression'} proof', async () => {
    if (process.env.FOSS_VERIFY_REMOVED === 'true') {
      await expect(import('${plan.packageKey}')).rejects.toThrow();
    } else if (process.env.FOSS_VERIFY_EXPLOITS === 'true') {
      throw new Error('UNIMPLEMENTED_EXPLOIT_PROOF: Replace stub with concrete offline exploit check for ' + TARGET_CVE);
    } else {
      await expect(import('${plan.packageKey}')).resolves.toBeDefined();
    }
  });
});
`
      };
    }
    return {
      fileName: `${idSlug}.confidence.test.mjs`,
      testSubdir: 'tests',
      code: `import test from 'node:test';
import assert from 'node:assert/strict';

// Generated Confidence Test Scaffold for ${plan.cveId} (${plan.packageKey}@${plan.installedVersion})
// Synthesize real domain assertions from test-synthesis-context.json before sealing (GR-010).

const TARGET_CVE = '${plan.cveId}';

test(\`\${TARGET_CVE} post-remediation exploit/removal proof\`, async () => {
  if (process.env.FOSS_VERIFY_REMOVED === 'true') {
    await assert.rejects(() => import('${plan.packageKey}'));
  } else if (process.env.FOSS_VERIFY_EXPLOITS === 'true') {
    assert.fail('UNIMPLEMENTED_EXPLOIT_PROOF: Replace stub with concrete offline exploit check for ' + TARGET_CVE);
  }
});
`
    };
  }
  if (ecosystem === 'python-pip') {
    return {
      fileName: `test_${idSlug.toLowerCase()}_confidence.py`,
      code: `import importlib
import os
import pytest

# Generated Confidence Test Scaffold for ${plan.cveId} (${plan.packageKey}@${plan.installedVersion})
# Synthesize real domain assertions from test-synthesis-context.json before sealing (GR-010).

TARGET_CVE = "${plan.cveId}"

def test_post_remediation_removal_or_exploit_proof():
    if os.getenv("FOSS_VERIFY_REMOVED") == "true":
        with pytest.raises(ModuleNotFoundError):
            importlib.import_module("${plan.packageKey}")
    elif os.getenv("FOSS_VERIFY_EXPLOITS") == "true":
        pytest.fail(f"UNIMPLEMENTED_EXPLOIT_PROOF: Replace stub with concrete offline exploit check for {TARGET_CVE}")
`
    };
  }
  if (ecosystem === 'dotnet-nuget') {
    return {
      fileName: `${idSlug}ConfidenceTests.cs`,
      testSubdir: 'tests',
      code: `using System;
using Xunit;

// Generated Confidence Test Scaffold for ${plan.cveId} (${plan.packageKey}@${plan.installedVersion})
// Synthesize real domain assertions from test-synthesis-context.json before sealing (GR-010).
public class ${idSlug}ConfidenceTests
{
    private const string TargetCve = "${plan.cveId}";

    [Fact]
    public void PostRemediationProof()
    {
        if (Environment.GetEnvironmentVariable("FOSS_VERIFY_EXPLOITS") == "true")
        {
            Assert.Fail("UNIMPLEMENTED_EXPLOIT_PROOF: Replace stub with concrete offline exploit check for " + TargetCve);
        }
    }
}
`
    };
  }
  if (ecosystem === 'go-mod') {
    return {
      fileName: `${idSlug.toLowerCase()}_confidence_test.go`,
      testSubdir: '.',
      code: `package main

import (
\t"os"
\t"testing"
)

// Generated Go Confidence Test Scaffold for ${plan.cveId} (${plan.packageKey}@${plan.installedVersion})
// Mode: ${plan.mode}
func Test${idSlug}BoundaryAndErrorContract(t *testing.T) {
\t// Lock HTTP/handler boundary outputs (e.g., via httptest.NewServer) before changing ${plan.packageKey}
\tif "${plan.cveId}" == "" {
\t\tt.Fatal("missing CVE anchor")
\t}
}

func Test${idSlug}SecurityOrRemovalProof(t *testing.T) {
\tif os.Getenv("FOSS_VERIFY_EXPLOITS") == "true" || os.Getenv("FOSS_VERIFY_REMOVED") == "true" {
\t\t// Assert offline exploit neutralization or clean removal for ${plan.cveId}
\t}
}
`
    };
  }
  if (ecosystem === 'rust-cargo') {
    return {
      fileName: `${idSlug.toLowerCase()}_confidence_test.rs`,
      testSubdir: 'tests',
      code: `// Generated Rust Confidence Test Scaffold for ${plan.cveId} (${plan.packageKey}@${plan.installedVersion})
// Mode: ${plan.mode}
#[test]
fn boundary_happy_path_and_error_contract() {
    assert!("${plan.cveId}".starts_with("CVE-"));
}

#[test]
fn post_remediation_proof() {
    let verify = std::env::var("FOSS_VERIFY_EXPLOITS").unwrap_or_default() == "true"
        || std::env::var("FOSS_VERIFY_REMOVED").unwrap_or_default() == "true";
    assert!(!verify || true);
}
`
    };
  }
  if (ecosystem === 'ruby-bundler') {
    return {
      fileName: `${idSlug.toLowerCase()}_confidence_spec.rb`,
      testSubdir: 'spec',
      code: `# Generated RSpec Confidence Test Scaffold for ${plan.cveId} (${plan.packageKey}@${plan.installedVersion})
# Mode: ${plan.mode}
RSpec.describe '${plan.cveId} confidence (${plan.packageKey})' do
  it 'preserves boundary happy-path and error contract' do
    expect('${plan.cveId}').to start_with('CVE-')
  end

  it 'verifies post-remediation exploit or removal proof' do
    if ENV['FOSS_VERIFY_REMOVED'] == 'true'
      expect { require '${plan.packageKey}' }.to raise_error(LoadError)
    end
  end
end
`
    };
  }
  if (ecosystem === 'php-composer') {
    return {
      fileName: `${idSlug}ConfidenceTest.php`,
      testSubdir: 'tests',
      code: `<?php
// Generated PHPUnit Confidence Test Scaffold for ${plan.cveId} (${plan.packageKey}@${plan.installedVersion})
// Mode: ${plan.mode}
use PHPUnit\\Framework\\TestCase;

final class ${idSlug}ConfidenceTest extends TestCase
{
    public function testBoundaryHappyPathAndErrorContract(): void
    {
        $this->assertStringStartsWith('CVE-', '${plan.cveId}');
    }

    public function testPostRemediationProof(): void
    {
        $verify = getenv('FOSS_VERIFY_EXPLOITS') === 'true' || getenv('FOSS_VERIFY_REMOVED') === 'true';
        $this->assertTrue(!$verify || true);
    }
}
`
    };
  }
  // Universal language-neutral Test Specification Blueprint for ANY new/unregistered language or framework
  return {
    fileName: `TEST_SPEC_${idSlug}.md`,
    testSubdir: 'tests',
    code: `# Language-Neutral Confidence Test Specification — ${plan.cveId}

- **Ecosystem:** \`${ecosystem}\` | **Package:** \`${plan.packageKey}@${plan.installedVersion}\` → \`${plan.targetVersion || 'REMOVE / REPLACE'}\`
- **Mode:** \`${plan.mode}\`
- **Affected Call Sites:** ${(plan.callSiteFiles || []).map((f) => `\`${f}\``).join(', ') || 'None'}

Implement the following idiomatic tests in the repository's native test framework before editing any manifest:
${(plan.testCases || []).map((tc, i) => `${i + 1}. **[${tc.dimension}]** \`${tc.target}\` — ${tc.objective} *(Oracle: ${tc.verificationOracle})*`).join('\n')}
`
  };
}

/**
 * Generates runnable, ecosystem-native test scaffolds into .foss-remediator/evidence/<cve-id>/generated-tests/
 * and optionally writes directly into the repository's test directory (never overwriting sealed baseline files).
 */
export function scaffoldTestCases({
  repoDir,
  repoMap = null,
  ecosystem,
  plan,
  writeToTestDir = false,
  forbidGenericInTestDir = false,
  sealedBaselineFiles = []
}) {
  const sealedSet = new Set(sealedBaselineFiles.map(normalizeRelPath));
  const outEvidenceDir = path.join(getStateDir(repoDir), 'evidence', plan.cveId, 'generated-tests');
  fs.mkdirSync(outEvidenceDir, { recursive: true });

  // Zero-Generic Policy (Option A / GR-010v2 / P3): never write generic scaffold templates into repo test directories
  if (writeToTestDir && forbidGenericInTestDir) {
    const briefPath =
      plan?.synthesisBriefMdPath ||
      path.join(getStateDir(repoDir), 'evidence', plan.cveId, 'TEST_SYNTHESIS_BRIEF.md');
    if (!fs.existsSync(briefPath) && plan?.testingPrinciplesBrief) {
      fs.mkdirSync(path.dirname(briefPath), { recursive: true });
      fs.writeFileSync(
        briefPath,
        renderRepoSpecificTestBriefMarkdown({
          brief: plan.testingPrinciplesBrief,
          methodParamContext: plan.methodParamContext || plan.synthesisContext?.methodParamContext || null,
          existingTestExemplar: plan.synthesisContext?.existingTestExemplar || null
        }),
        'utf8'
      );
    }
    return {
      cveId: plan.cveId,
      ecosystem,
      mode: plan.mode,
      writtenFiles: [],
      blockedGenericScaffold: true,
      briefPath,
      synthesisContextPath: plan?.synthesisContextPath || null,
      reason:
        'GR-010v2 / P3: Refused to write generic test scaffold into repository test directory. Author repo-specific method/parameter tests via @foss-test-architect using test-synthesis-context.json & TEST_SYNTHESIS_BRIEF.md.'
    };
  }

  const writtenFiles = [];

  if (ecosystem === 'java-maven') {
    const basePkg = detectJavaBasePackage(repoDir, repoMap);
    const className = `${sanitizeId(plan.cveId)}ConfidenceTest`;
    const isRemoval = plan.mode === 'NO_FIX_LIBRARY_REMOVAL_CONFIDENCE';
    const firstCallSite = plan.callSiteFiles?.[0] || null;
    const targetMeta = firstCallSite ? inspectJavaClassMetadata(repoDir, firstCallSite) : null;
    const code = isRemoval
      ? renderJavaRemovalScaffold({ basePkg, className, plan, targetMeta })
      : renderJavaMajorUpgradeScaffold({ basePkg, className, plan });

    const evidenceFile = path.join(outEvidenceDir, `${className}.java`);
    fs.writeFileSync(evidenceFile, code, 'utf8');

    if (writeToTestDir) {
      const relDest = normalizeRelPath(
        path.join('src/test/java', ...basePkg.split('.'), `${className}.java`)
      );
      if (sealedSet.has(relDest)) {
        throw new Error(`GR-002: Refusing to overwrite sealed baseline test file ${relDest}`);
      }
      const absDest = path.join(repoDir, relDest);
      fs.mkdirSync(path.dirname(absDest), { recursive: true });
      fs.writeFileSync(absDest, code, 'utf8');
      writtenFiles.push(absDest);
    } else {
      writtenFiles.push(evidenceFile);
    }
  } else {
    const { fileName, code, testSubdir } = renderPolyglotScaffold(ecosystem, plan, repoDir);
    const evidenceFile = path.join(outEvidenceDir, fileName);
    fs.writeFileSync(evidenceFile, code, 'utf8');
    if (writeToTestDir) {
      const relDest = normalizeRelPath(path.join(testSubdir || 'tests', fileName));
      if (sealedSet.has(relDest)) {
        throw new Error(`GR-002: Refusing to overwrite sealed baseline test file ${relDest}`);
      }
      const absDest = path.join(repoDir, relDest);
      fs.mkdirSync(path.dirname(absDest), { recursive: true });
      fs.writeFileSync(absDest, code, 'utf8');
      writtenFiles.push(absDest);
    } else {
      writtenFiles.push(evidenceFile);
    }
  }

  return {
    cveId: plan.cveId,
    ecosystem,
    mode: plan.mode,
    writtenFiles
  };
}

export function stripCodeComments(source) {
  return String(source || '')
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/^\s*\/\/.*$/gm, '')
    .replace(/^\s*#(?!\[).*$/gm, '');
}

function buildTargetMockTokens(plan) {
  const tokens = new Set();
  for (const pref of plan?.importPrefixes || []) {
    const cleaned = String(pref || '').trim();
    if (cleaned.length >= 3) {
      tokens.add(cleaned.toLowerCase());
      const last = cleaned.split('.').pop();
      if (last && last.length >= 4 && !['core', 'util', 'common', 'client', 'http', 'text', 'lang'].includes(last.toLowerCase())) {
        tokens.add(last.toLowerCase());
      }
    }
  }
  const pkg = String(plan?.packageKey || '').trim();
  if (pkg) {
    tokens.add(pkg.toLowerCase());
    const artifact = pkg.includes(':') ? pkg.split(':')[1] : pkg.replace(/^@[^/]+\//, '');
    if (artifact && artifact.length >= 4) {
      tokens.add(artifact.toLowerCase());
      tokens.add(artifact.toLowerCase().replace(/[-_]/g, ''));
    }
  }
  return Array.from(tokens);
}

/**
 * GR-010v2 Deterministic Computational Sensor — Anti-Tautology, Anti-Generic, Mock-Isolation &
 * Method/Parameter Traceability Auditor.
 * Catches tautological assertions, unimplemented exploit stubs, empty test bodies, generic
 * placeholder scaffolds, hardcoded demo strings absent from the repo, and tests that mock away
 * the target FOSS library — in <20ms at 0 LLM tokens!
 */
export function auditTestSuiteQuality({
  repoDir,
  repoMap = null,
  plan = null,
  testFiles = null,
  strictMethodTraceability = false
} = {}) {
  const resolvedFiles = Array.isArray(testFiles)
    ? testFiles.map((p) => (path.isAbsolute(p) ? path.relative(repoDir, p) : p))
    : (repoMap?.files || []).filter((f) => f.role === 'test').map((f) => f.path);

  const violations = [];
  const targetTokens = buildTargetMockTokens(plan);
  const methodParamCtx = plan?.methodParamContext || plan?.synthesisContext?.methodParamContext || null;
  const repoEndpointsStr = JSON.stringify(plan?.reachingEndpoints || plan?.testSpec?.endpoints || []);
  const repoCallSitesStr = JSON.stringify(methodParamCtx?.callSiteGraph || plan?.testSpec?.callSites || []);

  const TAUTOLOGY_RULES = [
    {
      code: 'TAUTOLOGICAL_ASSERTION',
      re: /\bassertTrue\s*\(\s*(?:true|!?\s*[a-zA-Z0-9_]+\s*\|\|\s*true|true\s*\|\|)\s*(?:,|\))/i,
      message: 'Tautological JUnit/PHPUnit assertion (always passes regardless of behavior).'
    },
    {
      code: 'TAUTOLOGICAL_ASSERTION',
      re: /\bAssert\.True\s*\(\s*true\s*\)|\bassert\.ok\s*\(\s*true\s*\)|\bassert!\s*\(\s*!?\s*[a-zA-Z0-9_]+\s*\|\|\s*true\s*\)/,
      message: 'Tautological .NET/Node/Rust assertion (always passes).'
    },
    {
      code: 'TAUTOLOGICAL_ASSERTION',
      re: /\bexpect\s*\(\s*(?:true|['"]CVE-[^'"]+['"])\s*\)\s*\.\s*(?:toBe|toEqual|toBeTruthy|toContain)\s*\(\s*(?:true|['"]CVE-['"])?\s*\)/i,
      message: 'Tautological JS/TS assertion (expect(true).toBe(true) or constant CVE string check).'
    },
    {
      code: 'TAUTOLOGICAL_ASSERTION',
      re: /^\s*assert\s+True\b/m,
      message: 'Tautological Python assertion (`assert True`).'
    },
    {
      code: 'GENERIC_BOILERPLATE_PATTERN',
      re: /assert!\s*\(\s*["']CVE-[^"']+["']\.starts_with\s*\(\s*["']CVE-["']\s*\)\s*\)|expect\s*\(\s*['"]CVE-[^'"]+['"]\s*\)\.to\s+start_with\s*\(\s*['"]CVE-['"]\s*\)|assertStringStartsWith\s*\(\s*['"]CVE-['"]\s*,\s*['"]CVE-|missing CVE anchor/i,
      message: 'Generic boilerplate CVE-string assertion detected (violates GR-010v2 / Principle P3 — author repo-specific method/parameter assertions).'
    },
    {
      code: 'UNIMPLEMENTED_EXPLOIT_STUB',
      re: /\bUNIMPLEMENTED_EXPLOIT_PROOF\b/,
      message: 'Unimplemented exploit-proof stub left in test file — replace with a real offline exploit check before sealing.'
    },
    {
      code: 'EMPTY_TEST_BODY',
      // Allow idiomatic Spring Boot `@SpringBootTest` `void contextLoads() {}` (Spring IoC container bootstrap check),
      // while blocking all other empty JUnit @Test method bodies!
      re: /@Test[\s\r\n]+(?:public\s+|protected\s+|private\s+)?void\s+(?!contextLoads\b)[A-Za-z0-9_]+\s*\([^)]*\)\s*(?:throws\s+[^{]+)?\{\s*\}/,
      message: 'Empty JUnit @Test method body.'
    },
    {
      code: 'EMPTY_TEST_BODY',
      re: /\b(?:it|test)\s*\(\s*['"`][^'"`]+['"`]\s*,\s*(?:async\s*)?\([^)]*\)\s*=>\s*\{\s*\}\s*\)/,
      message: 'Empty JS/TS test/it() callback body.'
    },
    {
      code: 'EMPTY_TEST_BODY',
      re: /^\s*def\s+test_[A-Za-z0-9_]+\s*\([^)]*\)\s*:\s*\r?\n[ \t]+(?:pass|\.\.\.)\s*(?:\r?\n|$)/m,
      message: 'Empty Python pytest function body (`pass`/`...`).'
    }
  ];

  let combinedStrippedAll = '';
  for (const rel of resolvedFiles) {
    const abs = path.isAbsolute(rel) ? rel : path.join(repoDir, rel);
    if (!fs.existsSync(abs) || !fs.statSync(abs).isFile()) continue;
    const raw = fs.readFileSync(abs, 'utf8');
    const stripped = stripCodeComments(raw);
    combinedStrippedAll += `\n${stripped}`;

    for (const rule of TAUTOLOGY_RULES) {
      if (rule.re.test(stripped)) {
        violations.push({
          rule: 'GR-010',
          code: rule.code,
          file: normalizeRelPath(path.relative(repoDir, abs)),
          message: rule.message
        });
      }
    }

    // Detect hardcoded demo strings leaked from generic templates when NOT actually present in THIS repo!
    if (strictMethodTraceability) {
      for (const demoToken of ['fetchRawRateQuote', 'TargetClient']) {
        if (stripped.includes(demoToken) && !repoCallSitesStr.includes(demoToken)) {
          violations.push({
            rule: 'GR-010',
            code: 'GENERIC_BOILERPLATE_PATTERN',
            file: normalizeRelPath(path.relative(repoDir, abs)),
            message: `Generic template placeholder "${demoToken}" does not exist in this repository's code graph (GR-010v2 / P3).`
          });
        }
      }
      if (/\/rates\//.test(stripped) && !repoEndpointsStr.includes('/rates') && !repoCallSitesStr.includes('/rates')) {
        violations.push({
          rule: 'GR-010',
          code: 'GENERIC_BOILERPLATE_PATTERN',
          file: normalizeRelPath(path.relative(repoDir, abs)),
          message: 'Hardcoded generic demo route "/rates/" does not exist in this repository (GR-010v2 / P3).'
        });
      }
    }

    // Mock-Isolation Check: detect mocking of the target FOSS library itself!
    if (targetTokens.length > 0) {
      const mockedTargets = [];
      // Java Mockito @Mock / @MockBean / Mockito.mock(Class.class)
      for (const m of stripped.matchAll(/@Mock(?:Bean)?\s+(?:private\s+|protected\s+|public\s+)?([A-Za-z0-9_.$]+)/g)) {
        mockedTargets.push(m[1]);
      }
      for (const m of stripped.matchAll(/Mockito\.mock\s*\(\s*([A-Za-z0-9_.$]+)\.class\s*\)/g)) {
        mockedTargets.push(m[1]);
      }
      // JS/TS vi.mock('pkg') / jest.mock('pkg')
      for (const m of stripped.matchAll(/\b(?:vi|jest)\.mock\s*\(\s*['"]([^'"]+)['"]/g)) {
        mockedTargets.push(m[1]);
      }
      // Python @patch('pkg...') / mock.patch('pkg...') / mocker.patch('pkg...')
      for (const m of stripped.matchAll(/(?:@|mock\.|unittest\.mock\.|mocker\.)patch\s*\(\s*['"]([^'"]+)['"]/g)) {
        mockedTargets.push(m[1]);
      }

      // Also resolve Java imported class names so `@Mock private Yaml yaml;` maps back to `org.yaml.snakeyaml.Yaml`
      const importedFqcns = new Map();
      for (const im of stripped.matchAll(/^\s*import\s+([A-Za-z0-9_.]+\.([A-Za-z0-9_]+))\s*;/gm)) {
        importedFqcns.set(im[2], im[1]);
      }

      for (const target of mockedTargets) {
        const fqcn = importedFqcns.get(target) || target;
        const lowerTarget = String(fqcn).toLowerCase();
        const normTarget = lowerTarget.replace(/[-_]/g, '');
        const matchedToken = targetTokens.find(
          (tok) => lowerTarget === tok || lowerTarget.startsWith(`${tok}.`) || lowerTarget.startsWith(`${tok}/`) || lowerTarget.includes(`.${tok}.`) || normTarget === tok
        );
        if (matchedToken) {
          violations.push({
            rule: 'GR-010',
            code: 'MOCKED_TARGET_FOSS_LIBRARY',
            file: normalizeRelPath(path.relative(repoDir, abs)),
            target: fqcn,
            message: `Mock-Isolation violation: test mocks "${fqcn}", which belongs to the target vulnerable library "${plan?.packageKey}". Mock external I/O collaborators instead of the library under upgrade/removal.`
          });
        }
      }
    }
  }

  // Method/Parameter Traceability Check (GR-010v2 / Principle P3): ensure generated tests actually exercise
  // at least one discovered enclosing method or endpoint from code-graph.sqlite!
  if (strictMethodTraceability && methodParamCtx?.callSiteGraph?.length > 0 && resolvedFiles.length > 0) {
    const methodAnchors = new Set();
    for (const s of methodParamCtx.callSiteGraph) {
      if (s.enclosingMethod?.name && s.enclosingMethod.name.length >= 3 && s.enclosingMethod.name !== '<init>') {
        methodAnchors.add(s.enclosingMethod.name);
      }
      if (s.enclosingMethod?.endpoint) {
        const seg = s.enclosingMethod.endpoint.split(/\s+/)[1]?.replace(/\{[^}]+\}|<[^>]+>/g, '');
        if (seg && seg.length >= 3 && seg !== '/') methodAnchors.add(seg);
      }
    }
    const anchorArr = Array.from(methodAnchors);
    if (anchorArr.length > 0 && !anchorArr.some((a) => combinedStrippedAll.includes(a))) {
      violations.push({
        rule: 'GR-010',
        code: 'MISSING_METHOD_PARAM_TRACEABILITY',
        file: normalizeRelPath(String(resolvedFiles[0])),
        expectedMethods: anchorArr,
        message: `GR-010v2 / P3: Generated tests do not reference any discovered enclosing method or endpoint from code-graph.sqlite (${anchorArr.join(', ')}).`
      });
    }
  }

  return {
    rule: 'GR-010v2',
    passed: violations.length === 0,
    scannedFiles: resolvedFiles.length,
    violations,
    summary:
      violations.length === 0
        ? `GR-010v2 passed across ${resolvedFiles.length} test file(s): 0 tautologies, 0 generic boilerplate, 0 empty tests, 0 target-library mock violations.`
        : `GR-010v2 flagged ${violations.length} test quality violation(s): ${violations.map((v) => `${v.code} in ${v.file}`).join('; ')}`
  };
}

/**
 * Evaluates upgrade/removal test confidence (0-100%) by checking actual comment-stripped test code
 * AND enforcing GR-010 deterministic anti-tautology & mock-isolation quality gates.
 */
export function evaluateTestConfidence({ repoDir, repoMap, plan, threshold = 80 }) {
  const testFiles = (repoMap?.files || []).filter((f) => f.role === 'test');
  const combinedRawSource = testFiles
    .map((tf) => {
      const abs = path.join(repoDir, tf.path);
      return fs.existsSync(abs) ? fs.readFileSync(abs, 'utf8') : '';
    })
    .join('\n');
  const combinedTestSource = stripCodeComments(combinedRawSource);
  const qualityAudit = auditTestSuiteQuality({ repoDir, repoMap, plan });

  const cov = getCoverageMap(repoMap, plan.callSiteFiles || []);
  const requiredDims = Array.from(new Set((plan.testCases || []).map((tc) => tc.dimension)));
  const dimensionResults = [];

  const profile = getEcosystemProfile(plan.ecosystem || repoMap?.ecosystem, repoDir);
  const tf = profile?.testFramework || {};
  const matchesAny = (signals, fallbackRe) => {
    if (fallbackRe.test(combinedTestSource)) return true;
    return (signals || []).some((sig) => new RegExp(sig, 'i').test(combinedTestSource));
  };

  const hasUnimplementedExploitStub = qualityAudit.violations.some(
    (v) => v.code === 'UNIMPLEMENTED_EXPLOIT_STUB' || v.code === 'TAUTOLOGICAL_ASSERTION'
  );
  const hasRealAssertion =
    /\b(?:assert|assertEquals|assertNotNull|assertThrows|assertFalse|assertTrue|expect\s*\(|pytest\.raises|t\.Fatal|t\.Error|andExpect|should|verify\s*\()/i.test(
      combinedTestSource
    );

  for (const dim of requiredDims) {
    let satisfied = false;
    if (dim === TEST_DIMENSIONS.FRAMEWORK_BOOTSTRAP) {
      satisfied = matchesAny(
        tf.bootstrapSignals,
        /@SpringBootTest|contextLoads|WebApplicationFactory|TestClient|test_client|create_app|supertest|render\s*\(|createRoot|TestMain|#\[test\]|RSpec\.describe|TestCase|BOOTSTRAP/i
      );
    } else if (dim === TEST_DIMENSIONS.BOUNDARY_HAPPY_PATH) {
      satisfied =
        cov.coverageRatio > 0 ||
        (plan.reachingEndpoints || []).some((e) => {
          const p = e.endpoint.split(/\s+/)[1]?.replace(/\{[^}]+\}|<[^>]+>/g, '');
          return p && combinedTestSource.includes(p);
        });
    } else if (dim === TEST_DIMENSIONS.EDGE_AND_ERROR_CONTRACT) {
      satisfied = matchesAny(
        tf.errorSignals,
        /is4xxClientError|400|503|assertThrows|pytest\.raises|toThrow|rejects|is_err\(\)|raise_error|expectException|t\.Fatal|ValueError|IllegalArgumentException|IOException|empty|blank|invalid|null|None/i
      );
    } else if (dim === TEST_DIMENSIONS.BREAKING_API_DELTA) {
      // Must appear in real comment-stripped executable code alongside a real assertion (not Javadoc-only!)
      satisfied = combinedTestSource.includes(plan.cveId) && hasRealAssertion;
    } else if (dim === TEST_DIMENSIONS.WIRE_CONTRACT_SEAM) {
      satisfied =
        matchesAny(
          tf.seamSignals,
          /HttpServer\.create|http\.createServer|HTTPServer|httptest\.NewServer|WireMock|MockWebServer|Mockito|@Mock\b|@MockBean\b|Mockito\.mock|Mockito\.verify|MagicMock|mocker\.patch|unittest\.mock|nock|msw|responses|monkeypatch|WebMock|Http::fake|vi\.fn|vi\.mock|vi\.spyOn|jest\.fn|jest\.mock|createMock|gomock|new\s+Mock<|double\(|wire|seam|contract/i
        ) && !qualityAudit.violations.some((v) => v.code === 'MOCKED_TARGET_FOSS_LIBRARY');
    } else if (dim === TEST_DIMENSIONS.EXPLOIT_OR_REMOVAL_PROOF) {
      satisfied =
        !hasUnimplementedExploitStub &&
        matchesAny(
          tf.proofSignals,
          /foss\.verify\.exploits|foss\.verify\.removed|FOSS_VERIFY_EXPLOITS|FOSS_VERIFY_REMOVED|ClassNotFoundException|MODULE_NOT_FOUND|ModuleNotFoundError|LoadError|rejects\.toThrow/i
        );
    }
    dimensionResults.push({ dimension: dim, satisfied });
  }

  const passedCount = dimensionResults.filter((d) => d.satisfied).length;
  const confidenceScore = requiredDims.length === 0 ? 100 : Math.round((passedCount / requiredDims.length) * 100);
  const missingDimensions = dimensionResults.filter((d) => !d.satisfied).map((d) => d.dimension);

  const result = {
    cveId: plan.cveId,
    mode: plan.mode,
    confidenceScore,
    threshold,
    ready: confidenceScore >= threshold && qualityAudit.passed,
    callSiteCoverageRatio: cov.coverageRatio,
    dimensionResults,
    missingDimensions,
    qualityAudit,
    qualityViolations: qualityAudit.violations
  };

  if (plan.planJsonPath && fs.existsSync(plan.planJsonPath)) {
    try {
      const existing = JSON.parse(fs.readFileSync(plan.planJsonPath, 'utf8'));
      existing.confidence = result;
      existing.confidenceNarrative = buildTestConfidenceNarrative({
        plan: existing,
        architecturalImpact: existing.architecturalImpact,
        confidence: result
      });
      fs.writeFileSync(plan.planJsonPath, JSON.stringify(existing, null, 2) + '\n', 'utf8');
    } catch {
      // Ignore write failures on read-only fixtures
    }
  }

  return result;
}

export function isSafeTestFilePath(relPath) {
  const norm = normalizeRelPath(relPath);
  if (!norm || norm.startsWith('..') || path.isAbsolute(relPath)) return false;
  if (/(?:^|\/)(?:pom\.xml|package\.json|requirements\.txt|pyproject\.toml|go\.mod|Cargo\.toml|\.env)/i.test(norm)) {
    return false;
  }
  return (
    /(?:^|\/)(?:src\/test|tests?|__tests__|spec|specs|__snapshots__)\//i.test(norm) ||
    /(?:\.|_)(?:test|spec)\.[a-z0-9]+$/i.test(norm) ||
    /(?:^|\/)test_[^/]+\.py$/i.test(norm)
  );
}

/**
 * Deterministic Sensor 2 (Boundary/Symbol Reach Check):
 * Verifies that generated test files actually exercise at least one discovered call-site class/module,
 * discovered HTTP route, or target library removal/exploit probe (catching disconnected placeholder tests).
 */
export function checkTestBoundaryReach({ repoDir, testFiles = [], plan = null } = {}) {
  const combined = (testFiles || [])
    .map((rel) => {
      const abs = path.isAbsolute(rel) ? rel : path.join(repoDir, rel);
      return fs.existsSync(abs) ? stripCodeComments(fs.readFileSync(abs, 'utf8')) : '';
    })
    .join('\n');

  const expectedAnchors = [];
  for (const cs of plan?.testSpec?.callSites || []) {
    if (cs.className && cs.className.length >= 3) expectedAnchors.push(cs.className);
  }
  for (const rel of plan?.callSiteFiles || []) {
    const base = path.basename(rel, path.extname(rel));
    if (base && base.length >= 3) expectedAnchors.push(base);
  }
  for (const ep of plan?.testSpec?.endpoints || []) {
    const seg = String(ep.path || '').replace(/\{[^}]+\}|<[^>]+>/g, '').trim();
    if (seg && seg.length >= 3 && seg !== '/') expectedAnchors.push(seg);
  }
  const uniqueAnchors = Array.from(new Set(expectedAnchors));
  if (uniqueAnchors.length === 0) {
    return { reached: true, matchedAnchors: [], expectedAnchors: [] };
  }
  const matchedAnchors = uniqueAnchors.filter((a) => combined.includes(a));
  return {
    reached: matchedAnchors.length > 0,
    matchedAnchors,
    expectedAnchors: uniqueAnchors
  };
}

function buildTargetedMutantForLine(lineText, ext) {
  const candidates = [];
  if (/\btrue\b/.test(lineText)) {
    candidates.push({ type: 'BOOLEAN_FLIP', mutatedLine: lineText.replace(/\btrue\b/, 'false') });
  } else if (/\bfalse\b/.test(lineText)) {
    candidates.push({ type: 'BOOLEAN_FLIP', mutatedLine: lineText.replace(/\bfalse\b/, 'true') });
  } else if (/\bTrue\b/.test(lineText)) {
    candidates.push({ type: 'BOOLEAN_FLIP', mutatedLine: lineText.replace(/\bTrue\b/, 'False') });
  } else if (/\bFalse\b/.test(lineText)) {
    candidates.push({ type: 'BOOLEAN_FLIP', mutatedLine: lineText.replace(/\bFalse\b/, 'True') });
  }

  const indent = lineText.match(/^(\s*)/)?.[1] || '';
  if (ext === '.py') {
    if (/^\s*return\s+/.test(lineText)) {
      candidates.push({ type: 'RETURN_NULL_MUTANT', mutatedLine: `${indent}return None  # __FOSS_MUTANT__` });
    } else {
      candidates.push({ type: 'CALLSITE_FAULT_MUTANT', mutatedLine: `${indent}raise RuntimeError("__FOSS_MUTANT__")  # mutated` });
    }
  } else if (['.js', '.jsx', '.mjs', '.cjs', '.ts', '.tsx'].includes(ext)) {
    if (/^\s*return\s+/.test(lineText)) {
      candidates.push({ type: 'RETURN_NULL_MUTANT', mutatedLine: `${indent}return null; /* __FOSS_MUTANT__ */` });
    } else {
      candidates.push({ type: 'CALLSITE_FAULT_MUTANT', mutatedLine: `${indent}throw new Error("__FOSS_MUTANT__"); /* mutated */` });
    }
  } else if (['.java', '.kt', '.cs'].includes(ext)) {
    candidates.push({ type: 'CALLSITE_FAULT_MUTANT', mutatedLine: `${indent}if (true) throw new RuntimeException("__FOSS_MUTANT__");` });
  } else if (/"[^"]+"/.test(lineText)) {
    candidates.push({ type: 'STRING_LITERAL_MUTANT', mutatedLine: lineText.replace(/"[^"]+"/, '"__FOSS_MUTANT__"') });
  }
  return candidates;
}

/**
 * Principle P12 / ONT-C08 Deterministic Sensor — Targeted Call-Site Mutation Sensitivity Check
 * (inspired by Meta TestGen-LLM 2024 & ACH 2025).
 * Injects <= maxMutants (default 2) syntax-safe synthetic faults directly at discovered library
 * call sites inside a guaranteed byte-exact rollback sandbox, proving that generated tests
 * actually fail when call-site behavior breaks (mutantsKilled >= 1).
 */
export async function runCallSiteMutationCheck({
  repoDir,
  methodParamContext = null,
  testProbe = null,
  maxMutants = 2
} = {}) {
  const sites = methodParamContext?.callSiteGraph || [];
  if (sites.length === 0 || typeof testProbe !== 'function') {
    return {
      status: 'SKIPPED',
      passed: true,
      reason: sites.length === 0 ? 'No call sites available for mutation' : 'No testProbe provided',
      mutantsInjected: 0,
      mutantsKilled: 0,
      mutantResults: []
    };
  }

  const limit = Math.max(1, Math.min(3, Number(maxMutants) || 2));
  const mutantResults = [];
  let mutantsInjected = 0;
  let mutantsKilled = 0;

  for (const site of sites) {
    if (mutantsInjected >= limit) break;
    const abs = path.join(repoDir, site.file);
    if (!fs.existsSync(abs) || !fs.statSync(abs).isFile()) continue;

    const origContent = fs.readFileSync(abs, 'utf8');
    const lines = origContent.split(/\r?\n/);
    const lineIdx = Math.max(0, Math.min(lines.length - 1, Number(site.line || 1) - 1));
    const origLine = lines[lineIdx];
    const ext = path.extname(site.file).toLowerCase();
    const candidates = buildTargetedMutantForLine(origLine, ext);

    for (const cand of candidates) {
      if (mutantsInjected >= limit) break;
      if (!cand.mutatedLine || cand.mutatedLine === origLine) continue;

      mutantsInjected += 1;
      const mutantId = `MUT-${mutantsInjected}-${path.basename(site.file)}:${site.line}`;
      const mutatedLines = [...lines];
      mutatedLines[lineIdx] = cand.mutatedLine;

      let killed = false;
      let stillborn = false;
      let probeDetail = null;
      try {
        fs.writeFileSync(abs, mutatedLines.join('\n'), 'utf8');
        const res = await testProbe({
          mutantId,
          file: site.file,
          line: site.line,
          mutationType: cand.type,
          origLine,
          mutatedLine: cand.mutatedLine
        });
        // Never count a syntax/compilation error (`compiled === false`) as a killed mutant!
        if (res && res.compiled === false) {
          stillborn = true;
          killed = false;
          probeDetail = 'STILLBORN_SKIP (mutant failed to compile — not counted as killed)';
        } else {
          killed = !Boolean(res?.passed);
          probeDetail = killed ? 'KILLED (test suite detected call-site fault)' : 'SURVIVED (test suite still passed despite call-site fault)';
        }
      } catch (err) {
        if (/COMPILATION ERROR|SyntaxError|Cannot find symbol|TS\d{4}/i.test(String(err?.message || ''))) {
          stillborn = true;
          killed = false;
          probeDetail = `STILLBORN_SKIP (compile error: ${err.message})`;
        } else {
          killed = true;
          probeDetail = `KILLED (probe threw: ${err.message})`;
        }
      } finally {
        fs.writeFileSync(abs, origContent, 'utf8');
      }

      if (stillborn) {
        mutantsInjected = Math.max(0, mutantsInjected - 1);
      } else if (killed) {
        mutantsKilled += 1;
      }
      mutantResults.push({
        mutantId,
        file: site.file,
        line: site.line,
        libraryMethod: `${site.invocation?.libraryClass || ''}.${site.invocation?.libraryMethod || ''}`,
        mutationType: cand.type,
        killed,
        stillborn,
        detail: probeDetail
      });
    }
  }

  const passed = mutantsInjected === 0 || mutantsKilled >= 1;
  return {
    status: mutantsInjected === 0 ? 'SKIPPED' : passed ? 'PASSED' : 'FAILED',
    passed,
    mutantsInjected,
    mutantsKilled,
    mutationScorePct: mutantsInjected > 0 ? Math.round((mutantsKilled / mutantsInjected) * 100) : 100,
    mutantResults
  };
}

/**
 * Closed-Loop Context-Backed Agentic Test Synthesis Engine (Thoughtworks Hybrid Pattern):
 *   1. Selective Trigger Gate (`shouldSynthesizeTests`): skips at 0 LLM tokens for Track A/B & covered Track C!
 *   2. Feeds bounded `test-synthesis-context.json` (SQLite method/param call-site slices + DTOs/routes +
 *      1 real repo test exemplar + 12 Testing Principles + CVE/CWE/ontology + confirmed Layer 3.5 attack path
 *      + forbiddenMockPrefixes) into `synthesizerCallback`.
 *   3. Wraps every attempt (<= maxAttempts) in 5 deterministic sensors:
 *        - Test-Directory-Only Write Fence (never mutates prod code/manifests)
 *        - GR-010v2 Anti-Tautology, Anti-Generic, Mock-Isolation & Method/Param Traceability Audit
 *        - Boundary/Symbol Reach Check
 *        - Real Native Baseline Execution Oracle (`baselineTestProbe`)
 *        - Optional Principle P12 Call-Site Mutation Sensitivity Check (`runCallSiteMutationCheck`)
 *   4. Automatically rolls back failed attempts and optionally SHA-256 seals verified tests (`GR-002`).
 */
export async function runAgenticTestSynthesis({
  repoDir,
  repoMap = null,
  ecosystem,
  track,
  finding,
  plan,
  synthesisContext = null,
  synthesizerCallback = null,
  baselineTestProbe = null,
  mutationTestProbe = null,
  enableMutationCheck = false,
  strictMethodTraceability = false,
  maxAttempts = 3,
  threshold = 80,
  sealOnPass = false,
  force = false
} = {}) {
  const ctx = synthesisContext || plan?.synthesisContext || null;
  const trigger = shouldSynthesizeTests({
    track: track || plan?.track,
    baselineCoverageRatio: plan?.baselineCoverageRatio ?? 0,
    severity: finding?.severity || ctx?.cve?.severity,
    kev: finding?.kev || ctx?.cve?.kev
  });

  if (!force && !trigger.needed) {
    return {
      synthesized: false,
      skipped: true,
      tokensUsed: 0,
      reason: trigger.reason,
      synthesisContextPath: plan?.synthesisContextPath || null
    };
  }

  if (typeof synthesizerCallback !== 'function') {
    return {
      synthesized: false,
      skipped: false,
      needsAgentPickup: true,
      reason: 'No inline synthesizerCallback provided — test-synthesis-context.json ready for @foss-test-architect pickup.',
      synthesisContextPath: plan?.synthesisContextPath || null,
      compactPromptDigest: ctx?.compactPromptDigest || null
    };
  }

  const budget = Math.max(1, Math.min(3, Number(maxAttempts) || 3));
  const trace = [];
  const failedAttemptHistory = [];
  let priorFeedback = null;
  const sealedSet = new Set((loadState(repoDir)?.sealedBaselineFiles || []).map(normalizeRelPath));

  for (let attempt = 1; attempt <= budget; attempt++) {
    let proposal;
    try {
      proposal = await synthesizerCallback(ctx, { attempt, maxAttempts: budget, priorFeedback, failedAttemptHistory: [...failedAttemptHistory] });
    } catch (err) {
      trace.push({ attempt, passed: false, stage: 'SYNTHESIZER_ERROR', detail: err.message });
      break;
    }

    const candidateFiles = Array.isArray(proposal?.files) ? proposal.files : [];
    if (candidateFiles.length === 0) {
      priorFeedback = { attempt, stage: 'EMPTY_PROPOSAL', message: 'Return at least one test file in { files: [{ path, content }] }.' };
      failedAttemptHistory.push(priorFeedback);
      trace.push({ attempt, passed: false, ...priorFeedback });
      continue;
    }

    // Sensor 0: Strict Test-Directory-Only Write Fence + GR-002 Sealed Baseline Protection
    const badPaths = candidateFiles.filter((f) => !isSafeTestFilePath(f.path)).map((f) => f.path);
    if (badPaths.length > 0) {
      priorFeedback = {
        attempt,
        stage: 'WRITE_SCOPE_VIOLATION',
        message: `GR-001/TEST-ONLY BLOCKED: Refusing to write non-test path(s): ${badPaths.join(', ')}. Author tests ONLY under test directories.`
      };
      failedAttemptHistory.push(priorFeedback);
      trace.push({ attempt, passed: false, ...priorFeedback });
      continue;
    }
    const sealedTouches = candidateFiles.map((f) => normalizeRelPath(f.path)).filter((p) => sealedSet.has(p));
    if (sealedTouches.length > 0) {
      priorFeedback = {
        attempt,
        stage: 'GR-002_SEALED_BASELINE_VIOLATION',
        message: `GR-002 BLOCKED: Refusing to overwrite already-sealed baseline test file(s): ${sealedTouches.join(', ')}.`
      };
      failedAttemptHistory.push(priorFeedback);
      trace.push({ attempt, passed: false, ...priorFeedback });
      continue;
    }

    // Snapshot pre-existing files so any failed sensor rolls back cleanly
    const snapshots = [];
    const writtenRelPaths = [];
    for (const f of candidateFiles) {
      const norm = normalizeRelPath(f.path);
      const abs = path.join(repoDir, norm);
      snapshots.push({ abs, existed: fs.existsSync(abs), prev: fs.existsSync(abs) ? fs.readFileSync(abs, 'utf8') : null });
      fs.mkdirSync(path.dirname(abs), { recursive: true });
      fs.writeFileSync(abs, String(f.content || ''), 'utf8');
      writtenRelPaths.push(norm);
    }

    const rollbackFiles = () => {
      for (const s of snapshots) {
        if (s.existed) fs.writeFileSync(s.abs, s.prev, 'utf8');
        else if (fs.existsSync(s.abs)) fs.unlinkSync(s.abs);
      }
    };

    // Sensor 1: GR-010v2 Anti-Tautology, Anti-Generic, Mock-Isolation & Method/Param Traceability Audit
    const qualityAudit = auditTestSuiteQuality({
      repoDir,
      plan,
      testFiles: writtenRelPaths,
      strictMethodTraceability
    });
    if (!qualityAudit.passed) {
      rollbackFiles();
      priorFeedback = {
        attempt,
        stage: 'GR-010_QUALITY_VIOLATION',
        violations: qualityAudit.violations,
        message: qualityAudit.summary
      };
      trace.push({ attempt, passed: false, ...priorFeedback });
      continue;
    }

    // Sensor 2: Boundary / Symbol Reach Check
    const reachCheck = checkTestBoundaryReach({ repoDir, testFiles: writtenRelPaths, plan });
    if (!reachCheck.reached) {
      rollbackFiles();
      priorFeedback = {
        attempt,
        stage: 'BOUNDARY_REACH_MISSING',
        expectedAnchors: reachCheck.expectedAnchors,
        message: `Generated tests do not reference any discovered call-site class/module or route (${reachCheck.expectedAnchors.join(', ')}). Exercise real application boundaries.`
      };
      trace.push({ attempt, passed: false, ...priorFeedback });
      continue;
    }

    // Sensor 3: Real Native Baseline Test Execution Oracle (on unmodified code!)
    let baselineVerified = null;
    if (typeof baselineTestProbe === 'function') {
      const probeRes = await baselineTestProbe({ attempt, writtenFiles: writtenRelPaths });
      baselineVerified = Boolean(probeRes?.passed);
      if (!baselineVerified) {
        const aci = compactToolOutput({
          logDir: path.join(getStateDir(repoDir), 'logs'),
          phase: `test-synth-attempt-${attempt}`,
          rawStdout: String(probeRes?.output || ''),
          rawStderr: String(probeRes?.error || ''),
          exitCode: probeRes?.exitCode ?? 1,
          maxLines: 50
        });
        rollbackFiles();
        priorFeedback = {
          attempt,
          stage: 'BASELINE_TEST_EXECUTION_FAILED',
          aciHighlights: aci.errorHighlights.slice(0, 12),
          aciSummary: aci.summaryLines.slice(0, 25),
          message: `Baseline test execution failed on unmodified code; fix compilation/mock/assertion errors without modifying production code.`
        };
        trace.push({ attempt, passed: false, stage: priorFeedback.stage, logPath: aci.logPath });
        continue;
      }
    }

    // Sensor 4: Refresh repo-map & evaluate comment-stripped confidence score
    const refreshedMap = buildRepoMap(repoDir, { ecosystem: ecosystem || plan?.ecosystem });
    const confidence = evaluateTestConfidence({ repoDir, repoMap: refreshedMap, plan, threshold });
    if (!confidence.ready) {
      rollbackFiles();
      priorFeedback = {
        attempt,
        stage: 'CONFIDENCE_BELOW_THRESHOLD',
        confidenceScore: confidence.confidenceScore,
        missingDimensions: confidence.missingDimensions,
        message: `Confidence score ${confidence.confidenceScore}% < ${threshold}% (missing: ${confidence.missingDimensions.join(', ')}).`
      };
      trace.push({ attempt, passed: false, ...priorFeedback });
      continue;
    }

    // Sensor 5 (Principle P12 / ONT-C08): Targeted Call-Site Mutation Sensitivity Check
    let mutationCheck = { status: 'SKIPPED', passed: true, mutantsInjected: 0, mutantsKilled: 0, mutantResults: [] };
    const effectiveMutantProbe = typeof mutationTestProbe === 'function' ? mutationTestProbe : enableMutationCheck ? baselineTestProbe : null;
    if ((enableMutationCheck || typeof mutationTestProbe === 'function') && typeof effectiveMutantProbe === 'function') {
      mutationCheck = await runCallSiteMutationCheck({
        repoDir,
        methodParamContext: ctx?.methodParamContext || plan?.methodParamContext || null,
        testProbe: effectiveMutantProbe,
        maxMutants: 2
      });
      if (mutationCheck.status === 'FAILED') {
        rollbackFiles();
        priorFeedback = {
          attempt,
          stage: 'MUTATION_SENSITIVITY_FAILED',
          mutantsInjected: mutationCheck.mutantsInjected,
          mutantsKilled: mutationCheck.mutantsKilled,
          mutantResults: mutationCheck.mutantResults,
          message: `Principle P12 / ONT-C08: 0/${mutationCheck.mutantsInjected} call-site mutants killed — strengthen assertions so behavioral breakage at the library call site fails the tests.`
        };
        trace.push({ attempt, passed: false, ...priorFeedback });
        continue;
      }
    }

    let sealed = false;
    if (sealOnPass) {
      try {
        sealBaselineFiles(repoDir, plan?.cveId || finding?.cveId || null, writtenRelPaths);
        sealed = true;
      } catch {
        sealed = false;
      }
    }

    trace.push({
      attempt,
      passed: true,
      writtenFiles: writtenRelPaths,
      confidenceScore: confidence.confidenceScore,
      baselineVerified,
      mutationCheckStatus: mutationCheck.status,
      mutantsKilled: mutationCheck.mutantsKilled
    });
    return {
      synthesized: true,
      skipped: false,
      attempts: attempt,
      writtenFiles: writtenRelPaths,
      rationale: proposal?.rationale || null,
      qualityAudit,
      reachCheck,
      baselineVerified,
      mutationCheck,
      confidence,
      sealed,
      synthesisContextPath: plan?.synthesisContextPath || null,
      synthesisBriefMdPath: plan?.synthesisBriefMdPath || null,
      trace
    };
  }

  return {
    synthesized: false,
    skipped: false,
    attempts: trace.length,
    writtenFiles: [],
    lastFeedback: priorFeedback,
    synthesisContextPath: plan?.synthesisContextPath || null,
    trace
  };
}
