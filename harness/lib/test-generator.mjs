import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { compactToolOutput } from './aci-logger.mjs';
import { queryMethodParamContext } from './code-graph-sqlite.mjs';
import { inspectCallSiteCoverage } from './coverage-parser.mjs';
import { buildRepoMap, getCoverageMap, queryDependencySlice } from './repo-map.mjs';
import { TRACKS, getStateDir, loadState, normalizeRelPath, sealBaselineFiles } from './state-machine.mjs';
import { getEcosystemProfile } from './adapter-loader.mjs';
import {
  analyzeMajorUpgradeFailureModes,
  renderMajorUpgradeFailureModesMarkdown
} from './major-upgrade-failure-modes.mjs';
import {
  buildMethodParamTestRequirements,
  buildStructuredCommentExample,
  renderRepoSpecificTestBriefMarkdown,
  STRUCTURED_TEST_COMMENT_CONTRACT,
  TESTING_PRINCIPLES
} from './test-principles.mjs';
import {
  buildTestConfidenceNarrative,
  computeArchitecturalImpact,
  renderArchitecturalImpactMarkdown,
  renderTestConfidenceMarkdown
} from './architectural-narrative.mjs';
import { mdTableRow, normalizeMarkdown } from './markdown-lint.mjs';
import { readPersistedSdlcContext } from './sdlc-context.mjs';

function extractLineNumberedSurroundingCode(repoDir, relFile, targetLine = 1, radius = 12) {
  if (!repoDir || !relFile) return null;
  const abs = path.isAbsolute(relFile) ? relFile : path.join(repoDir, relFile);
  if (!fs.existsSync(abs) || !fs.statSync(abs).isFile()) return null;
  try {
    const lines = fs.readFileSync(abs, 'utf8').split(/\r?\n/);
    const ln = Math.max(1, Math.min(lines.length, Number(targetLine) || 1));
    const start = Math.max(1, ln - radius);
    const end = Math.min(lines.length, ln + radius);
    const numbered = [];
    for (let i = start; i <= end; i++) {
      const marker = i === ln ? '>>>' : '   ';
      numbered.push(`${marker} L${String(i).padStart(4, ' ')} | ${lines[i - 1]}`);
    }
    return { startLine: start, endLine: end, callLine: ln, text: numbered.join('\n') };
  } catch {
    return null;
  }
}

function summarizeConfluenceArchitectureContext(repoDir, sdlcContext = null) {
  const ctx = sdlcContext || (repoDir ? readPersistedSdlcContext(repoDir) : null);
  if (!ctx) return null;
  const pages = (ctx.confluencePages || []).map((p) => ({
    title: p.title || 'Confluence Architecture / SDLC Page',
    url: p.url || null,
    loaded: Boolean(p.loaded),
    excerpt: String(p.excerpt || p.summary || p.fullText || '').replace(/\s+/g, ' ').trim().slice(0, 600)
  }));
  const directives = Array.isArray(ctx.sdlcDirectives) ? ctx.sdlcDirectives.slice(0, 10) : [];
  const agentFiles = (ctx.agentFiles || []).map((f) => f.path || f).filter(Boolean);
  if (pages.length === 0 && directives.length === 0 && agentFiles.length === 0) return null;
  return {
    agentFiles,
    confluencePages: pages,
    sdlcDirectives: directives,
    agentGuidance: ctx.agentGuidance || null
  };
}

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
  codeGraphPrebuilt = false,
  sdlcContext = null,
  abiDiff = null,
  buildErrorOutput = '',
  ledger = null,
  applicationId = null,
  orgUnit = 'default-org'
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
    codeGraphPrebuilt,
    sdlcContext,
    abiDiff,
    buildErrorOutput,
    ledger,
    applicationId,
    orgUnit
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
    '1. Load exact repo call-site context via `foss_test_gen` (`action: "synthesis-context"`) and synthesize 100% repo-specific tests with LLM (`@foss-test-architect`, NEVER static templates) including 6-tag structured developer rationale comments.',
    '2. Run the synthesized tests against the **current unmodified baseline** to lock observable behavior.',
    '3. Verify readiness (`>= 80%`) & seal baseline files via `foss_test_gen` (`action: "verify-and-seal"`).',
    '4. Only then perform the major upgrade or EOL library removal/replacement and re-verify 100% pass + `cli.mjs ci-gate`.',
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
  codeGraphPrebuilt = false,
  sdlcContext = null,
  abiDiff = null,
  buildErrorOutput = '',
  ledger = null,
  applicationId = null,
  orgUnit = 'default-org'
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

  // Recall bounded Contrastive Strategy Cards (<= 3 cards, <= 320 tokens) + Repo DNA test idioms from SQLite memory
  let recalledTestMemory = null;
  let repoDnaProfile = null;
  if (ledger?.memory) {
    try {
      const fromMaj = finding?.installedVersion ? Number.parseInt(String(finding.installedVersion).split('.')[0], 10) : null;
      const toMaj = finding?.targetVersion ? Number.parseInt(String(finding.targetVersion).split('.')[0], 10) : null;
      recalledTestMemory = ledger.memory.recallStrategies({
        ecosystem,
        packageKey: finding?.packageKey || null,
        fromMajor: Number.isFinite(fromMaj) ? fromMaj : null,
        toMajor: Number.isFinite(toMaj) ? toMaj : null,
        orgUnit,
        applicationId,
        queryText: `${finding?.packageKey || ''} ${finding?.cveId || ''} ${track || ''}`,
        maxCards: 3,
        maxTokens: 320
      });
      if (applicationId) repoDnaProfile = ledger.memory.getRepoProfile(applicationId);
    } catch {
      // non-fatal
    }
  }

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
      const surrounding = extractLineNumberedSurroundingCode(repoDir, site.file, site.line, 12);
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
        surroundingCodeWithLines: surrounding?.text || null,
        surroundingWindow: surrounding ? { startLine: surrounding.startLine, endLine: surrounding.endLine, callLine: surrounding.callLine } : null,
        snippet: String(site.enclosingMethod?.body || surrounding?.text || site.invocation?.exactCallText || '').slice(0, 2200)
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
    reachability,
    abiDiff,
    buildErrorOutput
  });
  const confluenceArchitectureContext = summarizeConfluenceArchitectureContext(repoDir, sdlcContext);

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
      ...(cs.surroundingCodeWithLines
        ? [`    Surrounding Repo Lines (with >>> call-site marker):\n${String(cs.surroundingCodeWithLines).split(/\r?\n/).slice(0, 18).map((l) => `      ${l}`).join('\n')}`]
        : cs.snippet
          ? [`    Repo Snippet:\n${String(cs.snippet).split(/\r?\n/).slice(0, 14).map((l) => `      ${l}`).join('\n')}`]
          : [])
    ];
  });

  const inlineFailureModes = (majorUpgradeFailureModes?.failureModes || [])
    .slice(0, 5)
    .map(
      (fm) =>
        `  - [${fm.code} | ${fm.category} | ${fm.severity}] (${(fm.requiredSotaTestPatterns || []).join(',')}) ${fm.concreteFailureMechanism.slice(0, 210)} | Assert: ${(fm.mustAssert || [])[0] || ''}`
    );

  const inlineRetiredMethods = (majorUpgradeFailureModes?.retiredMethodImpacts?.impacts || [])
    .slice(0, 5)
    .map(
      (rm) =>
        `  - [${rm.changeKind}] ${rm.symbol}: ${rm.reason} | Fix: ${rm.concreteFixStrategy}`
    );

  const inlineConfluenceArch = confluenceArchitectureContext
    ? [
        ...(confluenceArchitectureContext.confluencePages || [])
          .slice(0, 3)
          .map((p) => `  - Confluence: ${p.title}${p.url ? ` (${p.url})` : ''}${p.excerpt ? ` — ${p.excerpt.slice(0, 240)}` : ''}`),
        ...(confluenceArchitectureContext.sdlcDirectives || [])
          .slice(0, 4)
          .map((d) => `  - Repo SDLC/Architecture Directive: ${d}`)
      ]
    : [];

  const structuredCommentExample = buildStructuredCommentExample({
    ecosystem,
    cveId: finding?.cveId,
    packageKey: finding?.packageKey,
    installedVersion: finding?.installedVersion,
    targetVersion: finding?.targetVersion,
    site: methodParamContext?.callSiteGraph?.[0] || null,
    failureMode: majorUpgradeFailureModes?.failureModes?.[0] || null,
    principles: testingPrinciplesBrief.principleCodes || ['P1', 'P2', 'P3', 'P4', 'P6', 'P10']
  });

  // 3-Zone KV-Cache-Friendly Prompt Digest (Zone 1 Static Rules -> Zone 2 CVE & Library Failure Modes -> Zone 3 Repo Call Sites & Return Usage)
  const compactPromptDigest = [
    '[AGENTIC TEST SYNTHESIS RULES — STATIC PREFIX]',
    'Hard Rules: NEVER use static test templates, generic scaffolds, hardcoded demo values, or placeholder assertions (GR-010v2 / P3). Every test MUST be LLM-synthesized from the exact repo context below.',
    'Ground EVERY test in: (1) the exact original repo method signature & arguments passed into the library, (2) how downstream code consumes the return value (keys, casts, null guards, caller contracts), (3) every matched major-version upgrade failure mode, and (4) the CVE exploit/removal proof (P10).',
    'MANDATORY Structured Developer Comments: Supplement EVERY generated test file & test method with structured context-rich comments containing `CVE:`, `Call-Site:`, `Return-Contract:`, `Failure-Mode:`, `Principles:`, and `Rationale:` explaining in plain English why this test guarantees before == after behavior and what production outage/exploit it catches.',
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
    ...(inlineRetiredMethods.length ? [`Retired / Changed Library Methods & Required Code Fixes (${majorUpgradeFailureModes.retiredMethodImpacts.count}):`, ...inlineRetiredMethods] : []),
    ...(recalledTestMemory?.promptBlock ? [recalledTestMemory.promptBlock] : []),
    ...(inlineConfluenceArch.length ? ['Repo-Specific Confluence Architecture & SDLC Context:', ...inlineConfluenceArch] : []),
    '',
    '[REPO-SPECIFIC CALL SITES, PARAMETERS, RETURN-VALUE USAGE & EXEMPLAR]',
    `Call-Site Files: ${(targetFiles || []).slice(0, 4).join(', ') || 'none'}`,
    ...(repoDnaProfile?.testFrameworkIdioms && Object.keys(repoDnaProfile.testFrameworkIdioms).length > 0
      ? [`Repo DNA Test Idioms: ${JSON.stringify(repoDnaProfile.testFrameworkIdioms).slice(0, 220)}`]
      : []),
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
    retiredMethodImpacts: majorUpgradeFailureModes?.retiredMethodImpacts || { hasRetiredMethodBreaks: false, count: 0, impacts: [] },
    confluenceArchitectureContext,
    testingPrinciplesBrief,
    testSpec: spec,
    callSiteCodeSlices,
    existingTestExemplar,
    requiredDimensions,
    structuredCommentContract: STRUCTURED_TEST_COMMENT_CONTRACT,
    structuredCommentExample,
    testQualityRules: [
      'NEVER use static test templates, generic scaffolds, hardcoded demo routes, or constant CVE string assertions (GR-010v2 / P3). All test cases MUST be LLM-synthesized from repo snippets and CVE context.',
      'Ground every test in the exact call-site method, invoked library method, parameter domain, option keys, return-value downstream consumers, DTO schemas, and branch/exception paths from methodParamContext.',
      'Cover every matched major-version upgrade failure mode (silent defaults, return-type drift, exception shifts, security hardening, transitive linkage).',
      'Supplement every generated test file and test case with structured context-rich developer comments (`CVE:`, `Call-Site:`, `Return-Contract:`, `Failure-Mode:`, `Principles:`, `Rationale:`) explaining why the test exists and how it guarantees behavioral parity.',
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
    const firstEp = plan?.testSpec?.endpoints?.[0]?.path || plan?.reachingEndpoints?.[0]?.endpoint?.split(/\s+/)?.[1] || '/health';
    const firstSite = plan?.methodParamContext?.callSiteGraph?.[0]?.enclosingMethod?.name || plan?.callSiteFiles?.[0] || plan.packageKey;
    return {
      fileName: `${idSlug.toLowerCase()}_confidence_test.go`,
      testSubdir: '.',
      code: `package main

import (
\t"net/http"
\t"net/http/httptest"
\t"os"
\t"testing"
)

// Repo-Grounded Go Confidence Test Starter for ${plan.cveId} (${plan.packageKey}@${plan.installedVersion})
// Call Site / Anchor: ${firstSite} | Endpoint: ${firstEp} | Mode: ${plan.mode}
// Replace the stub below with real domain assertions from test-synthesis-context.json before sealing (GR-010v2).
func Test${idSlug}BoundaryAndErrorContract(t *testing.T) {
\tsrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
\t\tif r.URL.Path == "${firstEp}" {
\t\t\tw.WriteHeader(http.StatusOK)
\t\t\treturn
\t\t}
\t\tw.WriteHeader(http.StatusBadRequest)
\t}))
\tdefer srv.Close()

\tresp, err := http.Get(srv.URL + "${firstEp}")
\tif err != nil {
\t\tt.Fatalf("boundary call failed for ${plan.cveId} (${firstSite}): %v", err)
\t}
\tif resp.StatusCode != http.StatusOK {
\t\tt.Errorf("expected 200 for ${firstEp}, got %d", resp.StatusCode)
\t}
}

func Test${idSlug}SecurityOrRemovalProof(t *testing.T) {
\tif os.Getenv("FOSS_VERIFY_EXPLOITS") == "true" || os.Getenv("FOSS_VERIFY_REMOVED") == "true" {
\t\tt.Fatalf("UNIMPLEMENTED_EXPLOIT_PROOF: Replace stub with concrete offline exploit/removal check for ${plan.cveId} (${firstSite})")
\t}
}
`
    };
  }
  if (ecosystem === 'rust-cargo') {
    const firstSite = plan?.methodParamContext?.callSiteGraph?.[0]?.enclosingMethod?.name || plan?.callSiteFiles?.[0] || plan.packageKey;
    return {
      fileName: `${idSlug.toLowerCase()}_confidence_test.rs`,
      testSubdir: 'tests',
      code: `// Repo-Grounded Rust Confidence Test Starter for ${plan.cveId} (${plan.packageKey}@${plan.installedVersion})
// Call Site / Anchor: ${firstSite} | Mode: ${plan.mode}
// Replace with real domain assertions from test-synthesis-context.json before sealing (GR-010v2).
#[test]
fn post_remediation_proof_${idSlug.toLowerCase()}() {
    let verify = std::env::var("FOSS_VERIFY_EXPLOITS").unwrap_or_default() == "true"
        || std::env::var("FOSS_VERIFY_REMOVED").unwrap_or_default() == "true";
    if verify {
        panic!("UNIMPLEMENTED_EXPLOIT_PROOF: Replace stub with concrete offline exploit/removal check for ${plan.cveId} (${firstSite})");
    }
}
`
    };
  }
  if (ecosystem === 'ruby-bundler') {
    const firstSite = plan?.methodParamContext?.callSiteGraph?.[0]?.enclosingMethod?.name || plan?.callSiteFiles?.[0] || plan.packageKey;
    return {
      fileName: `${idSlug.toLowerCase()}_confidence_spec.rb`,
      testSubdir: 'spec',
      code: `# Repo-Grounded RSpec Confidence Test Starter for ${plan.cveId} (${plan.packageKey}@${plan.installedVersion})
# Call Site / Anchor: ${firstSite} | Mode: ${plan.mode}
# Replace with real domain assertions from test-synthesis-context.json before sealing (GR-010v2).
RSpec.describe '${plan.cveId} confidence (${plan.packageKey} -> ${firstSite})' do
  it 'verifies post-remediation exploit or removal proof' do
    if ENV['FOSS_VERIFY_REMOVED'] == 'true'
      expect { require '${plan.packageKey}' }.to raise_error(LoadError)
    elsif ENV['FOSS_VERIFY_EXPLOITS'] == 'true'
      raise 'UNIMPLEMENTED_EXPLOIT_PROOF: Replace stub with concrete offline exploit check for ${plan.cveId}'
    end
  end
end
`
    };
  }
  if (ecosystem === 'php-composer') {
    const firstSite = plan?.methodParamContext?.callSiteGraph?.[0]?.enclosingMethod?.name || plan?.callSiteFiles?.[0] || plan.packageKey;
    return {
      fileName: `${idSlug}ConfidenceTest.php`,
      testSubdir: 'tests',
      code: `<?php
// Repo-Grounded PHPUnit Confidence Test Starter for ${plan.cveId} (${plan.packageKey}@${plan.installedVersion})
// Call Site / Anchor: ${firstSite} | Mode: ${plan.mode}
// Replace with real domain assertions from test-synthesis-context.json before sealing (GR-010v2).
use PHPUnit\\Framework\\TestCase;

final class ${idSlug}ConfidenceTest extends TestCase
{
    public function testPostRemediationProof(): void
    {
        if (getenv('FOSS_VERIFY_EXPLOITS') === 'true' || getenv('FOSS_VERIFY_REMOVED') === 'true') {
            $this->fail('UNIMPLEMENTED_EXPLOIT_PROOF: Replace stub with concrete offline exploit/removal check for ${plan.cveId}');
        }
        $this->assertNotEmpty('${firstSite}');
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
 * Deterministic Structured Developer-Comment Auditor:
 * Inspects raw (unstripped) test source code to verify context-rich structured comments
 * (`CVE`, `Call-Site`, `Return-Contract`, `Failure-Mode`, `Principles`, `Rationale`)
 * and extracts developer-readable rationale entries for summary/deep-dive reports.
 */
export function auditStructuredTestComments(rawSource, { file = null } = {}) {
  const raw = String(rawSource || '');
  const TAG_PATTERNS = [
    { tag: 'CVE', re: /(?:@cve\b|\bCVE\s*:)/i },
    { tag: 'Call-Site', re: /(?:@call-site\b|\bCall[\s-]?Site\s*:)/i },
    { tag: 'Return-Contract', re: /(?:@return-contract\b|\bReturn[\s-]?Contract\s*:|\bReturn[\s-]?Usage\s*:)/i },
    { tag: 'Failure-Mode', re: /(?:@failure-mode\b|\bFailure[\s-]?Mode\s*:)/i },
    { tag: 'Principles', re: /(?:@principles?\b|\bPrinciples?\s*:)/i },
    { tag: 'Rationale', re: /(?:@rationale\b|\bRationale\s*:|\bWhy\s*:)/i }
  ];

  const coveredTags = [];
  const missingTags = [];
  const extractedFields = {};
  for (const tp of TAG_PATTERNS) {
    if (tp.re.test(raw)) {
      coveredTags.push(tp.tag);
      const lineMatch = raw.match(new RegExp(`(?:\\/\\/|\\*|#|""")?\\s*(?:${tp.re.source})\\s*([^\\r\\n*]+)`, 'i'));
      if (lineMatch && lineMatch[1]) {
        extractedFields[tp.tag] = lineMatch[1].trim().replace(/\*\/\s*$/, '').slice(0, 220);
      }
    } else {
      missingTags.push(tp.tag);
    }
  }

  const coreRequired = ['CVE', 'Call-Site', 'Rationale'];
  const missingCore = coreRequired.filter((t) => !coveredTags.includes(t));
  const scorePct = Math.round((coveredTags.length / TAG_PATTERNS.length) * 100);
  const passed = missingCore.length === 0 && coveredTags.length >= 4;

  return {
    file,
    passed,
    scorePct,
    coveredTags,
    missingTags,
    missingCore,
    extractedFields
  };
}

/**
 * GR-010v2 Deterministic Computational Sensor — Anti-Static-Template, Anti-Tautology,
 * Anti-Generic, Mock-Isolation, Method/Parameter Traceability & Structured Comment Auditor.
 */
export function auditTestSuiteQuality({
  repoDir,
  repoMap = null,
  plan = null,
  testFiles = null,
  strictMethodTraceability = false,
  forbidStaticTemplates = true,
  requireStructuredComments = false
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
  const structuredCommentResults = [];
  for (const rel of resolvedFiles) {
    const abs = path.isAbsolute(rel) ? rel : path.join(repoDir, rel);
    if (!fs.existsSync(abs) || !fs.statSync(abs).isFile()) continue;
    const raw = fs.readFileSync(abs, 'utf8');
    const normRel = normalizeRelPath(path.relative(repoDir, abs));
    const stripped = stripCodeComments(raw);
    combinedStrippedAll += `\n${stripped}`;

    // Static Template Prohibition Check (Architecture Principle P3 / GR-010v2)
    if (forbidStaticTemplates) {
      if (
        /Generated\s+(?:by\s+FOSS\s+Remediator\s+)?(?:Major-Upgrade|Library-Removal|Vitest|Confidence|Go|Rust|RSpec|PHPUnit|static)?\s*(?:Confidence\s+)?(?:Test\s+)?(?:Scaffold|Suite)|Repo-Grounded\s+(?:Go|Rust|RSpec|PHPUnit)\s+Confidence\s+Test\s+Starter|AUTO-GENERATED\s+STATIC\s+TEMPLATE|STATIC\s+TEST\s+SCAFFOLD/i.test(
          raw
        )
      ) {
        violations.push({
          rule: 'GR-010',
          code: 'STATIC_TEMPLATE_FORBIDDEN',
          file: normRel,
          message:
            'Architecture Principle (P3 / GR-010v2): Static test template/scaffold marker detected. Tests MUST be LLM-synthesized from repo code snippets and CVE context.'
        });
      }
    }

    // Structured Developer Comment Check (CVE, Call-Site, Return-Contract, Failure-Mode, Principles, Rationale)
    const commentCheck = auditStructuredTestComments(raw, { file: normRel });
    structuredCommentResults.push(commentCheck);
    if (requireStructuredComments && !commentCheck.passed) {
      violations.push({
        rule: 'GR-010',
        code: 'MISSING_STRUCTURED_DEVELOPER_COMMENTS',
        file: normRel,
        missingTags: commentCheck.missingTags,
        message: `Structured developer rationale comments incomplete in "${normRel}" (score ${commentCheck.scorePct}%; missing: ${commentCheck.missingTags.join(', ')}). Supplement comments with CVE, Call-Site, Return-Contract, Failure-Mode, Principles, and Rationale.`
      });
    }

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
      // Go gomock: NewMock<Type>(ctrl)
      for (const m of stripped.matchAll(/\bNewMock([A-Za-z0-9_]+)\s*\(/g)) {
        mockedTargets.push(m[1]);
      }
      // .NET Moq: new Mock<Type>()
      for (const m of stripped.matchAll(/\bnew\s+Mock\s*<\s*([A-Za-z0-9_.]+)\s*>/g)) {
        mockedTargets.push(m[1]);
      }
      // Ruby RSpec: double('Type') / instance_double('Type') / class_double('Type')
      for (const m of stripped.matchAll(/\b(?:instance_|class_)?double\s*\(\s*['"]?([A-Za-z0-9_:]+)['"]?/g)) {
        mockedTargets.push(m[1]);
      }
      // PHP PHPUnit: createMock(Type::class) / getMockBuilder(Type::class)
      for (const m of stripped.matchAll(/\b(?:createMock|getMockBuilder)\s*\(\s*([A-Za-z0-9_\\]+)::class/g)) {
        mockedTargets.push(m[1].replace(/\\/g, '.'));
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

  const filesWithStructuredComments = structuredCommentResults.filter((r) => r.passed).length;
  const structuredComments = {
    filesEvaluated: structuredCommentResults.length,
    filesWithStructuredComments,
    passed: structuredCommentResults.length === 0 || filesWithStructuredComments === structuredCommentResults.length,
    coveragePct:
      structuredCommentResults.length > 0
        ? Math.round((filesWithStructuredComments / structuredCommentResults.length) * 100)
        : 0,
    perFile: structuredCommentResults
  };

  return {
    rule: 'GR-010v2',
    passed: violations.length === 0,
    scannedFiles: resolvedFiles.length,
    violations,
    structuredComments,
    summary:
      violations.length === 0
        ? `GR-010v2 passed across ${resolvedFiles.length} test file(s): 0 static templates, 0 tautologies, 0 generic boilerplate, 0 empty tests, 0 target-library mock violations (structured developer comments: ${filesWithStructuredComments}/${structuredCommentResults.length}).`
        : `GR-010v2 flagged ${violations.length} test quality violation(s): ${violations.map((v) => `${v.code} in ${v.file}`).join('; ')}`
  };
}

function extractFailureModeKeywords(fm) {
  const tokens = new Set();
  for (const m of fm?.triggerMethods || []) {
    const clean = String(m || '').trim();
    if (clean.length >= 3 && clean !== '*' && clean !== '<init>') tokens.add(clean);
  }
  const text = `${fm?.concreteFailureMechanism || ''} ${(fm?.mustAssert || []).join(' ')}`;
  for (const m of text.matchAll(/`([A-Za-z0-9_./:-]{3,60})`/g)) {
    tokens.add(m[1]);
  }
  const catHints = {
    SIGNATURE_AND_CONSTRUCTOR_BREAK: ['LoaderOptions', 'SafeConstructor', 'Constructor', 'SecurityFilterChain', 'requestMatchers', 'new '],
    SILENT_DEFAULT_BEHAVIOR_SHIFT: ['default', 'option', 'trailing', '404', 'limit', 'strict', 'timeout', 'allowDuplicateKeys', 'verify'],
    RETURN_TYPE_SHAPE_AND_NULLABILITY_DRIFT: ['BigDecimal', 'null', 'None', 'undefined', 'get(', 'instanceof', 'typeof', 'assertEquals', 'toEqual'],
    EXCEPTION_HIERARCHY_AND_ERROR_CONTRACT_SHIFT: ['assertThrows', 'pytest.raises', 'toThrow', 'rejects', 'Exception', 'Error', '400', '503'],
    SECURITY_HARDENING_REGRESSION: ['FOSS_VERIFY_EXPLOITS', 'foss.verify.exploits', 'ScriptEngineManager', 'ConstructorException', 'YAMLException', 'XSS', 'reject', '400'],
    ENCODING_PRECISION_AND_LOCALE_DRIFT: ['BigDecimal', 'UTF-8', '0.', 'decimal', 'scale', 'encoding', 'precision'],
    FRAMEWORK_TRANSITIVE_AND_CLASSPATH_SKEW: ['SpringBootTest', 'contextLoads', 'jakarta', 'ClassNotFoundException', 'WebApplicationFactory', 'TestClient'],
    STATE_CONCURRENCY_AND_RESOURCE_LIFECYCLE: ['close', 'timeout', 'concurrent', 'pool', 'retry', 'thread']
  };
  for (const h of catHints[fm?.category] || []) tokens.add(h);
  return Array.from(tokens);
}

/**
 * Evaluates upgrade/removal test confidence (0-100%) using CALL-SITE-SCOPED comment-stripped
 * test analysis, GR-010v2 anti-tautology / mock-isolation / method traceability gates,
 * 1:1 major-upgrade failure-mode verification, return-value consumer checks, and optional
 * native line/branch coverage ingestion (JaCoCo / LCOV / Istanbul / Coverage.py / Cobertura).
 */
export function evaluateTestConfidence({
  repoDir,
  repoMap,
  plan,
  threshold = 80,
  testFiles = null,
  strictMethodTraceability = null,
  forbidStaticTemplates = true,
  requireStructuredComments = false,
  coveragePath = null
}) {
  const allRepoTestFiles = (repoMap?.files || []).filter((f) => f.role === 'test').map((f) => normalizeRelPath(f.path));
  const explicitFiles = Array.isArray(testFiles) && testFiles.length > 0
    ? testFiles.map((p) => normalizeRelPath(path.isAbsolute(p) ? path.relative(repoDir, p) : p))
    : null;

  const candidatePaths = explicitFiles || allRepoTestFiles;
  const loadedTests = [];
  for (const rel of candidatePaths) {
    const abs = path.join(repoDir, rel);
    if (!fs.existsSync(abs) || !fs.statSync(abs).isFile()) continue;
    const raw = fs.readFileSync(abs, 'utf8');
    loadedTests.push({ path: rel, raw, stripped: stripCodeComments(raw) });
  }

  // Build relevance anchors from THIS repo's discovered call sites, endpoints, and CVE ID
  const methodParamCtx = plan?.methodParamContext || plan?.synthesisContext?.methodParamContext || null;
  const callSiteGraph = methodParamCtx?.callSiteGraph || [];
  const relevanceAnchors = new Set();
  if (plan?.cveId) {
    relevanceAnchors.add(plan.cveId);
    relevanceAnchors.add(sanitizeId(plan.cveId));
  }
  for (const rel of plan?.callSiteFiles || []) {
    const base = path.basename(rel, path.extname(rel));
    if (base && base.length >= 3) relevanceAnchors.add(base);
  }
  for (const cs of callSiteGraph) {
    if (cs.enclosingMethod?.name && cs.enclosingMethod.name.length >= 3 && cs.enclosingMethod.name !== '<init>') {
      relevanceAnchors.add(cs.enclosingMethod.name);
    }
    const cls = cs.enclosingMethod?.fqcn ? String(cs.enclosingMethod.fqcn).split('.').slice(-2, -1)[0] : null;
    if (cls && cls.length >= 3) relevanceAnchors.add(cls);
  }
  for (const ep of plan?.reachingEndpoints || plan?.testSpec?.endpoints || []) {
    const rawEp = typeof ep === 'string' ? ep : ep?.endpoint || ep?.path || '';
    const seg = rawEp.split(/\s+/).pop()?.replace(/\{[^}]+\}|<[^>]+>/g, '').trim();
    if (seg && seg.length >= 3 && seg !== '/') relevanceAnchors.add(seg);
  }
  const anchorList = Array.from(relevanceAnchors);

  // Scope confidence evaluation strictly to tests relevant to THIS CVE / call sites when possible
  // so unrelated pre-existing tests in other modules never inflate the confidence score!
  let scopedTests = loadedTests;
  let ignoredUnrelatedTestFiles = [];
  let scopingMode = explicitFiles ? 'EXPLICIT_FILES' : 'REPO_FALLBACK';
  if (!explicitFiles && anchorList.length > 0 && loadedTests.length > 0) {
    const relevant = loadedTests.filter((t) => anchorList.some((a) => t.stripped.includes(a) || t.path.includes(a)));
    if (relevant.length > 0) {
      scopedTests = relevant;
      const relSet = new Set(relevant.map((t) => t.path));
      ignoredUnrelatedTestFiles = loadedTests.filter((t) => !relSet.has(t.path)).map((t) => t.path);
      scopingMode = 'CALL_SITE_SCOPED';
    }
  }

  const scopedTestPaths = scopedTests.map((t) => t.path);
  const combinedTestSource = scopedTests.map((t) => t.stripped).join('\n');
  const effectiveStrictTraceability =
    strictMethodTraceability !== null
      ? Boolean(strictMethodTraceability)
      : callSiteGraph.length > 0 && scopedTests.length > 0;
  const qualityAudit = auditTestSuiteQuality({
    repoDir,
    repoMap,
    plan,
    testFiles: scopedTestPaths,
    strictMethodTraceability: effectiveStrictTraceability,
    forbidStaticTemplates,
    requireStructuredComments
  });

  const cov = getCoverageMap(repoMap, plan.callSiteFiles || []);
  const nativeCoverage = inspectCallSiteCoverage(repoDir, callSiteGraph, { coveragePath });
  const requiredDims = Array.from(new Set((plan.testCases || []).map((tc) => tc.dimension)));
  const dimensionResults = [];

  const profile = getEcosystemProfile(plan.ecosystem || repoMap?.ecosystem, repoDir);
  const tf = profile?.testFramework || {};
  const matchingFilesFor = (signals, fallbackRe, pool = scopedTests) => {
    const matched = [];
    for (const t of pool) {
      const hit =
        fallbackRe.test(t.stripped) || (signals || []).some((sig) => new RegExp(sig, 'i').test(t.stripped));
      if (hit) matched.push(t.path);
    }
    return matched;
  };

  const hasUnimplementedExploitStub = qualityAudit.violations.some(
    (v) => v.code === 'UNIMPLEMENTED_EXPLOIT_STUB' || v.code === 'TAUTOLOGICAL_ASSERTION'
  );
  const hasRealAssertion =
    /\b(?:assert|assertEquals|assertNotNull|assertThrows|assertFalse|assertTrue|expect\s*\(|pytest\.raises|t\.Fatal|t\.Error|andExpect|should|verify\s*\()/i.test(
      combinedTestSource
    );

  // Per-call-site grounded behavioral parity checks (exact method + return-value consumers + caught exceptions + native line hits)
  const callSiteChecks = callSiteGraph.map((site) => {
    const enc = site.enclosingMethod || {};
    const inv = site.invocation || {};
    const ru = inv.returnUsage || {};
    const methodName = enc.name && enc.name !== '<init>' ? enc.name : null;
    const className = path.basename(site.file || '', path.extname(site.file || ''));
    const siteAnchors = [methodName, className].filter((s) => s && s.length >= 3);
    const matchedTestFiles = scopedTests
      .filter((t) => siteAnchors.some((a) => t.stripped.includes(a)))
      .map((t) => t.path);
    const siteTestCode = scopedTests
      .filter((t) => matchedTestFiles.includes(t.path))
      .map((t) => t.stripped)
      .join('\n');

    const retKeys = ru.accessedKeysOrProps || [];
    const retTypes = ru.expectedTypes || [];
    const verifiedRetTokens = [...retKeys, ...retTypes].filter((tok) => tok && siteTestCode.includes(tok));
    const returnConsumersVerified =
      retKeys.length + retTypes.length === 0
        ? matchedTestFiles.length > 0 && hasRealAssertion
        : verifiedRetTokens.length > 0;

    const caughtExceptions = inv.caughtExceptions || [];
    const branchGuards = inv.branchGuards || [];
    const errorContractVerified =
      caughtExceptions.length === 0 && branchGuards.length === 0
        ? /assertThrows|pytest\.raises|toThrow|rejects|400|503|Exception|Error/i.test(siteTestCode || combinedTestSource)
        : caughtExceptions.some((ex) => siteTestCode.includes(ex)) ||
          /assertThrows|pytest\.raises|toThrow|rejects|400|503|null|None|empty|blank|invalid/i.test(siteTestCode);

    const nativeSite = (nativeCoverage.perSiteCoverage || []).find(
      (c) => c.file === normalizeRelPath(site.file) && Number(c.line) === Number(site.line)
    );

    return {
      file: normalizeRelPath(site.file || ''),
      line: site.line || null,
      enclosingMethod: enc.fqcn || enc.name || site.file,
      enclosingSignature: enc.signature || null,
      libraryMethod: `${inv.libraryClass || plan?.packageKey || 'lib'}.${inv.libraryMethod || 'call'}`,
      argsSummary: (inv.args || []).map((a) => `${a.expr} (${a.inferredKind})`).join(', ') || 'none',
      optionKeys: inv.optionKeys || [],
      returnKeys: retKeys,
      returnTypes: retTypes,
      caughtExceptions,
      branchGuardsCount: branchGuards.length,
      referencedInTests: matchedTestFiles.length > 0,
      returnConsumersVerified,
      errorContractVerified,
      matchedTestFiles,
      nativeLineHits: nativeSite ? nativeSite.lineHits : null,
      nativeExecuted: nativeSite ? nativeSite.executed : null,
      nativeBranchCovered: nativeSite ? nativeSite.branchCovered : null,
      nativeBranchMissed: nativeSite ? nativeSite.branchMissed : null
    };
  });

  // 1:1 Major-Upgrade Failure-Mode verification matrix
  const rawFailureModes =
    plan?.majorUpgradeFailureModes?.failureModes ||
    plan?.synthesisContext?.majorUpgradeFailureModes?.failureModes ||
    [];
  const failureModeChecks = rawFailureModes.map((fm) => {
    const keywords = extractFailureModeKeywords(fm);
    const matchedFiles = [];
    const matchedTokens = new Set();
    for (const t of scopedTests) {
      const hits = keywords.filter((kw) => kw.length >= 3 && t.stripped.toLowerCase().includes(kw.toLowerCase()));
      if (hits.length > 0) {
        matchedFiles.push(t.path);
        for (const h of hits) matchedTokens.add(h);
      }
    }
    const covered = matchedFiles.length > 0 && hasRealAssertion;
    return {
      code: fm.code,
      category: fm.category,
      severity: fm.severity,
      libraryLabel: fm.libraryLabel || null,
      concreteFailureMechanism: fm.concreteFailureMechanism,
      requiredSotaTestPatterns: fm.requiredSotaTestPatterns || [],
      covered,
      matchedTestFiles: matchedFiles,
      matchedEvidenceTokens: Array.from(matchedTokens).slice(0, 6),
      missingAssertionGuidance: covered ? null : (fm.mustAssert || [])[0] || fm.concreteFailureMechanism
    };
  });

  for (const dim of requiredDims) {
    let satisfied = false;
    let matchedFiles = [];
    let evidenceSummary = 'Not yet covered in scoped tests.';

    if (dim === TEST_DIMENSIONS.FRAMEWORK_BOOTSTRAP) {
      // Framework/container bootstrap is an application-wide smoke check (e.g., @SpringBootTest contextLoads),
      // while all 5 CVE-specific behavioral dimensions below remain strictly scoped to `scopedTests`!
      matchedFiles = matchingFilesFor(
        tf.bootstrapSignals,
        /@SpringBootTest|contextLoads|WebApplicationFactory|TestClient|test_client|create_app|supertest|render\s*\(|createRoot|TestMain|httptest\.NewServer|#\[test\]|RSpec\.describe|TestCase|BOOTSTRAP/i,
        loadedTests
      );
      satisfied = matchedFiles.length > 0;
      evidenceSummary = satisfied ? `Framework/app bootstrap verified in ${matchedFiles.join(', ')}.` : 'Missing framework/container bootstrap test.';
    } else if (dim === TEST_DIMENSIONS.BOUNDARY_HAPPY_PATH) {
      const siteFiles = callSiteChecks.filter((c) => c.referencedInTests).flatMap((c) => c.matchedTestFiles);
      const epFiles = scopedTests
        .filter((t) =>
          (plan.reachingEndpoints || []).some((e) => {
            const p = e.endpoint.split(/\s+/)[1]?.replace(/\{[^}]+\}|<[^>]+>/g, '');
            return p && t.stripped.includes(p);
          })
        )
        .map((t) => t.path);
      matchedFiles = Array.from(new Set([...siteFiles, ...epFiles]));
      satisfied = cov.coverageRatio > 0 || matchedFiles.length > 0;
      evidenceSummary = satisfied
        ? `Nominal call-site/endpoint boundary covered (${callSiteChecks.filter((c) => c.referencedInTests).length}/${callSiteChecks.length || 1} site(s)) in ${matchedFiles.join(', ') || 'existing mapped tests'}.`
        : 'No test exercises discovered call-site methods or endpoints.';
    } else if (dim === TEST_DIMENSIONS.EDGE_AND_ERROR_CONTRACT) {
      matchedFiles = matchingFilesFor(
        tf.errorSignals,
        /is4xxClientError|400|503|assertThrows|pytest\.raises|toThrow|rejects|is_err\(\)|raise_error|expectException|t\.Fatal|t\.Error|StatusBadRequest|ValueError|IllegalArgumentException|IOException|empty|blank|invalid|null|None/i
      );
      satisfied = matchedFiles.length > 0;
      evidenceSummary = satisfied ? `Error/edge contract assertions found in ${matchedFiles.join(', ')}.` : 'Missing invalid/null/boundary error contract tests.';
    } else if (dim === TEST_DIMENSIONS.BREAKING_API_DELTA) {
      matchedFiles = scopedTests.filter((t) => t.stripped.includes(plan.cveId)).map((t) => t.path);
      const coveredFms = failureModeChecks.filter((f) => f.covered).length;
      satisfied = matchedFiles.length > 0 && hasRealAssertion;
      evidenceSummary = satisfied
        ? `CVE-grounded regression test in ${matchedFiles.join(', ')} (${coveredFms}/${failureModeChecks.length} matched failure modes covered).`
        : 'Missing executable regression test anchored to CVE breaking-API deltas & major failure modes.';
    } else if (dim === TEST_DIMENSIONS.WIRE_CONTRACT_SEAM) {
      matchedFiles = matchingFilesFor(
        tf.seamSignals,
        /HttpServer\.create|http\.createServer|HTTPServer|httptest\.NewServer|WireMock|MockWebServer|Mockito|@Mock\b|@MockBean\b|Mockito\.mock|Mockito\.verify|MagicMock|mocker\.patch|unittest\.mock|nock|msw|responses|monkeypatch|WebMock|Http::fake|vi\.fn|vi\.mock|vi\.spyOn|jest\.fn|jest\.mock|createMock|gomock|new\s+Mock<|double\(|wire|seam|contract/i
      );
      const noTargetMock = !qualityAudit.violations.some((v) => v.code === 'MOCKED_TARGET_FOSS_LIBRARY');
      satisfied = matchedFiles.length > 0 && noTargetMock;
      evidenceSummary = !noTargetMock
        ? 'BLOCKED (GR-010): Test mocks the target vulnerable library itself instead of external I/O collaborators.'
        : satisfied
          ? `External collaborator / wire-seam isolation verified in ${matchedFiles.join(', ')} (real target library exercised).`
          : 'Missing external mock/wire-seam isolation test.';
    } else if (dim === TEST_DIMENSIONS.EXPLOIT_OR_REMOVAL_PROOF) {
      matchedFiles = matchingFilesFor(
        tf.proofSignals,
        /foss\.verify\.exploits|foss\.verify\.removed|FOSS_VERIFY_EXPLOITS|FOSS_VERIFY_REMOVED|ClassNotFoundException|MODULE_NOT_FOUND|ModuleNotFoundError|LoadError|rejects\.toThrow/i
      );
      satisfied = !hasUnimplementedExploitStub && matchedFiles.length > 0;
      evidenceSummary = hasUnimplementedExploitStub
        ? 'BLOCKED (GR-010): Unimplemented exploit stub or tautology detected.'
        : satisfied
          ? `Dual-mode offline exploit / absence proof found in ${matchedFiles.join(', ')}.`
          : 'Missing dual-mode FOSS_VERIFY_EXPLOITS / FOSS_VERIFY_REMOVED assertion.';
    }
    dimensionResults.push({ dimension: dim, satisfied, matchedTestFiles: matchedFiles, evidenceSummary });
  }

  const passedCount = dimensionResults.filter((d) => d.satisfied).length;
  const confidenceScore = requiredDims.length === 0 ? 100 : Math.round((passedCount / requiredDims.length) * 100);
  const missingDimensions = dimensionResults.filter((d) => !d.satisfied).map((d) => d.dimension);

  const callSitesCoveredCount = callSiteChecks.filter((c) => c.referencedInTests).length;
  const returnConsumersCoveredCount = callSiteChecks.filter((c) => c.returnConsumersVerified).length;
  const failureModesCoveredCount = failureModeChecks.filter((f) => f.covered).length;
  const criticalFailureModesUncovered = failureModeChecks.filter((f) => f.severity === 'CRITICAL' && !f.covered);

  const summaryMetrics = {
    scopedTestFilesCount: scopedTestPaths.length,
    ignoredUnrelatedTestFilesCount: ignoredUnrelatedTestFiles.length,
    callSitesTotal: callSiteChecks.length,
    callSitesCovered: callSitesCoveredCount,
    callSitesCoveredPct: callSiteChecks.length > 0 ? Math.round((callSitesCoveredCount / callSiteChecks.length) * 100) : null,
    returnConsumersCoveredPct: callSiteChecks.length > 0 ? Math.round((returnConsumersCoveredCount / callSiteChecks.length) * 100) : null,
    failureModesTotal: failureModeChecks.length,
    failureModesCovered: failureModesCoveredCount,
    failureModesCoveredPct: failureModeChecks.length > 0 ? Math.round((failureModesCoveredCount / failureModeChecks.length) * 100) : null,
    criticalFailureModesUncoveredCount: criticalFailureModesUncovered.length,
    nativeCallSiteLineCoveragePct: nativeCoverage.callSiteLineCoveragePct
  };

  const behavioralParityMatrix = {
    scopingMode,
    scopedTestFiles: scopedTestPaths,
    ignoredUnrelatedTestFiles,
    callSiteChecks,
    failureModeChecks,
    nativeCoverage,
    structuredCommentsCheck: qualityAudit.structuredComments || null,
    summaryMetrics,
    developerTakeaway:
      confidenceScore >= threshold && qualityAudit.passed && criticalFailureModesUncovered.length === 0
        ? `High behavioral parity confidence (${confidenceScore}%): ${scopedTestPaths.length} scoped test file(s) cover ${callSitesCoveredCount}/${callSiteChecks.length} call site(s) and ${failureModesCoveredCount}/${failureModeChecks.length} matched upgrade failure mode(s) with 0 GR-010v2 violations.`
        : `Confidence gaps remain (${confidenceScore}%, threshold ${threshold}%): ${[
            missingDimensions.length ? `missing dimensions [${missingDimensions.join(', ')}]` : null,
            !qualityAudit.passed ? `${qualityAudit.violations.length} GR-010v2 violation(s)` : null,
            criticalFailureModesUncovered.length ? `${criticalFailureModesUncovered.length} uncovered CRITICAL failure mode(s): ${criticalFailureModesUncovered.map((f) => f.code).join(', ')}` : null
          ]
            .filter(Boolean)
            .join('; ')}.`
  };

  const result = {
    cveId: plan.cveId,
    mode: plan.mode,
    confidenceScore,
    threshold,
    ready: confidenceScore >= threshold && qualityAudit.passed,
    callSiteCoverageRatio: cov.coverageRatio,
    scopingMode,
    scopedTestFiles: scopedTestPaths,
    ignoredUnrelatedTestFiles,
    dimensionResults,
    missingDimensions,
    qualityAudit,
    qualityViolations: qualityAudit.violations,
    behavioralParityMatrix
  };

  if (plan.planJsonPath && fs.existsSync(plan.planJsonPath)) {
    try {
      const existing = JSON.parse(fs.readFileSync(plan.planJsonPath, 'utf8'));
      existing.confidence = result;
      existing.behavioralParityMatrix = behavioralParityMatrix;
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
  // 1. Semantic boundary-operator mutant (`<=` <-> `<`, `>=` <-> `>`, `===` <-> `!==`, `==` <-> `!=`)
  if (/<=/.test(lineText)) {
    candidates.push({ type: 'BOUNDARY_OPERATOR_MUTANT', mutatedLine: lineText.replace('<=', '<') });
  } else if (/>=/.test(lineText)) {
    candidates.push({ type: 'BOUNDARY_OPERATOR_MUTANT', mutatedLine: lineText.replace('>=', '>') });
  } else if (/===/.test(lineText)) {
    candidates.push({ type: 'BOUNDARY_OPERATOR_MUTANT', mutatedLine: lineText.replace('===', '!==') });
  } else if (/!==/.test(lineText)) {
    candidates.push({ type: 'BOUNDARY_OPERATOR_MUTANT', mutatedLine: lineText.replace('!==', '===') });
  } else if (/!=/.test(lineText)) {
    candidates.push({ type: 'BOUNDARY_OPERATOR_MUTANT', mutatedLine: lineText.replace('!=', '==') });
  } else if (/==/.test(lineText)) {
    candidates.push({ type: 'BOUNDARY_OPERATOR_MUTANT', mutatedLine: lineText.replace('==', '!=') });
  }

  // 2. Semantic boolean & library option-flag mutant (`true` <-> `false`, `verify=True` -> `verify=False`, `strict=True` -> `strict=False`)
  if (/\btrue\b/.test(lineText)) {
    candidates.push({ type: 'BOOLEAN_OR_OPTION_MUTANT', mutatedLine: lineText.replace(/\btrue\b/, 'false') });
  } else if (/\bfalse\b/.test(lineText)) {
    candidates.push({ type: 'BOOLEAN_OR_OPTION_MUTANT', mutatedLine: lineText.replace(/\bfalse\b/, 'true') });
  } else if (/\bTrue\b/.test(lineText)) {
    candidates.push({ type: 'BOOLEAN_OR_OPTION_MUTANT', mutatedLine: lineText.replace(/\bTrue\b/, 'False') });
  } else if (/\bFalse\b/.test(lineText)) {
    candidates.push({ type: 'BOOLEAN_OR_OPTION_MUTANT', mutatedLine: lineText.replace(/\bFalse\b/, 'True') });
  }

  // 3. String literal argument mutant
  if (/"[^"\\]{2,}"/.test(lineText) && !/^\s*(?:import|package|from)\b/.test(lineText)) {
    candidates.push({ type: 'STRING_LITERAL_MUTANT', mutatedLine: lineText.replace(/"[^"\\]{2,}"/, '"__FOSS_MUTANT__"') });
  }

  // 4. Semantic return-value / call-site fault mutant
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
    if (/^\s*return\s+/.test(lineText) && !/^\s*return\s*;/.test(lineText)) {
      candidates.push({ type: 'RETURN_NULL_MUTANT', mutatedLine: `${indent}if (true) throw new RuntimeException("__FOSS_MUTANT__");` });
    } else {
      candidates.push({ type: 'CALLSITE_FAULT_MUTANT', mutatedLine: `${indent}if (true) throw new RuntimeException("__FOSS_MUTANT__");` });
    }
  } else if (ext === '.go') {
    candidates.push({ type: 'CALLSITE_FAULT_MUTANT', mutatedLine: `${indent}panic("__FOSS_MUTANT__")` });
  }
  return candidates;
}

/**
 * Principle P12 / ONT-C08 Deterministic Sensor — Semantic Call-Site Mutation Sensitivity Check
 * (inspired by Meta TestGen-LLM 2024 & ACH 2025).
 * Injects <= maxMutants (default 2) semantic/behavioral faults directly at discovered library
 * call sites (with +/-2 line neighbor fallback for multi-line expressions) inside a byte-exact
 * rollback sandbox. Fail-closed when all injected mutants are stillborn unless native coverage
 * independently proves 100% call-site line execution!
 */
export async function runCallSiteMutationCheck({
  repoDir,
  methodParamContext = null,
  testProbe = null,
  maxMutants = 2,
  coverageEvidence = null,
  failClosedOnAllStillborn = true
} = {}) {
  const sites = methodParamContext?.callSiteGraph || [];
  if (sites.length === 0 || typeof testProbe !== 'function') {
    return {
      status: 'SKIPPED',
      passed: true,
      reason: sites.length === 0 ? 'No call sites available for mutation' : 'No testProbe provided',
      mutantsInjected: 0,
      mutantsKilled: 0,
      stillbornCount: 0,
      mutantResults: []
    };
  }

  const limit = Math.max(1, Math.min(4, Number(maxMutants) || 2));
  const mutantResults = [];
  let mutantsInjected = 0;
  let mutantsKilled = 0;
  let stillbornCount = 0;

  for (const site of sites) {
    if (mutantsInjected >= limit) break;
    const abs = path.join(repoDir, site.file);
    if (!fs.existsSync(abs) || !fs.statSync(abs).isFile()) continue;

    const origContent = fs.readFileSync(abs, 'utf8');
    const lines = origContent.split(/\r?\n/);
    const baseLineIdx = Math.max(0, Math.min(lines.length - 1, Number(site.line || 1) - 1));
    const ext = path.extname(site.file).toLowerCase();

    // Try exact call-site line first, then +/-1..2 neighbor lines if exact line produces stillborn compile error
    const probeLineIndexes = [baseLineIdx, baseLineIdx + 1, baseLineIdx - 1, baseLineIdx + 2]
      .filter((idx, pos, arr) => idx >= 0 && idx < lines.length && arr.indexOf(idx) === pos);

    let siteAchievedViable = false;
    for (const lineIdx of probeLineIndexes) {
      if (mutantsInjected >= limit || siteAchievedViable) break;
      const origLine = lines[lineIdx];
      if (!origLine || /^\s*(?:\/\/|#|\/\*|\*|import\b|package\b|from\b|\{|\})/.test(origLine)) continue;
      const candidates = buildTargetedMutantForLine(origLine, ext);

      for (const cand of candidates) {
        if (mutantsInjected >= limit) break;
        if (!cand.mutatedLine || cand.mutatedLine === origLine) continue;

        mutantsInjected += 1;
        const lineNum = lineIdx + 1;
        const mutantId = `MUT-${mutantResults.length + 1}-${path.basename(site.file)}:${lineNum}`;
        const mutatedLines = [...lines];
        mutatedLines[lineIdx] = cand.mutatedLine;

        let killed = false;
        let stillborn = false;
        let compiled = true;
        let probeDetail = null;
        let failingTestExcerpt = null;
        try {
          fs.writeFileSync(abs, mutatedLines.join('\n'), 'utf8');
          const res = await testProbe({
            mutantId,
            file: site.file,
            line: lineNum,
            mutationType: cand.type,
            origLine,
            mutatedLine: cand.mutatedLine
          });
          // Never count a syntax/compilation error (`compiled === false`) as a killed mutant!
          if (res && res.compiled === false) {
            compiled = false;
            stillborn = true;
            killed = false;
            probeDetail = 'STILLBORN_SKIP (mutant failed to compile — not counted as killed)';
          } else {
            killed = !Boolean(res?.passed);
            failingTestExcerpt = killed ? String(res?.error || res?.output || '').trim().slice(0, 240) || null : null;
            probeDetail = killed ? 'KILLED (test suite detected call-site behavioral fault)' : 'SURVIVED (test suite still passed despite call-site fault)';
          }
        } catch (err) {
          if (/COMPILATION ERROR|SyntaxError|Cannot find symbol|TS\d{4}/i.test(String(err?.message || ''))) {
            compiled = false;
            stillborn = true;
            killed = false;
            probeDetail = `STILLBORN_SKIP (compile error: ${err.message})`;
          } else {
            killed = true;
            failingTestExcerpt = String(err?.message || '').slice(0, 240);
            probeDetail = `KILLED (probe threw: ${err.message})`;
          }
        } finally {
          fs.writeFileSync(abs, origContent, 'utf8');
        }

        if (stillborn) {
          mutantsInjected = Math.max(0, mutantsInjected - 1);
          stillbornCount += 1;
        } else {
          siteAchievedViable = true;
          if (killed) mutantsKilled += 1;
        }
        mutantResults.push({
          mutantId,
          file: normalizeRelPath(site.file),
          line: lineNum,
          enclosingMethod: site.enclosingMethod?.fqcn || site.enclosingMethod?.name || site.file,
          libraryMethod: `${site.invocation?.libraryClass || ''}.${site.invocation?.libraryMethod || ''}`,
          mutationType: cand.type,
          origLine: origLine.trim().slice(0, 160),
          mutatedLine: cand.mutatedLine.trim().slice(0, 160),
          compiled,
          killed,
          stillborn,
          failingTestExcerpt,
          detail: probeDetail
        });
        // Once we got 1 viable result on this line, don't burn extra builds on redundant mutants on the exact same line
        if (siteAchievedViable) break;
      }
    }
  }

  let status;
  let passed;
  let reason = null;
  if (mutantsInjected > 0) {
    passed = mutantsKilled >= 1;
    status = passed ? 'PASSED' : 'FAILED';
    reason = passed
      ? `Killed ${mutantsKilled}/${mutantsInjected} viable call-site mutant(s) (${stillbornCount} stillborn skipped).`
      : `0/${mutantsInjected} viable call-site mutants killed — tests are insensitive to behavioral regressions at affected call sites.`;
  } else if (stillbornCount > 0 && failClosedOnAllStillborn) {
    // Fail-closed on all-stillborn unless native line coverage independently proves 100% execution of affected call sites!
    const covOk =
      coverageEvidence?.available &&
      coverageEvidence.callSitesTotal > 0 &&
      coverageEvidence.callSitesExecuted === coverageEvidence.callSitesTotal;
    if (covOk) {
      status = 'COVERAGE_FALLBACK_VERIFIED';
      passed = true;
      reason = `All ${stillbornCount} synthetic line mutant(s) were stillborn, but native ${coverageEvidence.format} coverage proved 100% (${coverageEvidence.callSitesExecuted}/${coverageEvidence.callSitesTotal}) call-site line execution.`;
    } else {
      status = 'FAILED_ALL_STILLBORN';
      passed = false;
      reason = `Fail-closed (P12): All ${stillbornCount} injected call-site mutant(s) were stillborn (0 viable mutants executed) and no 100% native line-coverage fallback was present.`;
    }
  } else {
    status = 'SKIPPED';
    passed = true;
    reason = 'No mutable executable lines found at call sites.';
  }

  return {
    status,
    passed,
    reason,
    mutantsInjected,
    mutantsKilled,
    stillbornCount,
    mutationScorePct: mutantsInjected > 0 ? Math.round((mutantsKilled / mutantsInjected) * 100) : passed ? 100 : 0,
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
  forbidStaticTemplates = true,
  requireStructuredComments = false,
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

    // Sensor 1: GR-010v2 Anti-Static-Template, Anti-Tautology, Mock-Isolation, Method Traceability & Structured Comments Audit
    const qualityAudit = auditTestSuiteQuality({
      repoDir,
      plan,
      testFiles: writtenRelPaths,
      strictMethodTraceability,
      forbidStaticTemplates,
      requireStructuredComments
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

    // Sensor 4: Refresh repo-map & evaluate call-site-scoped comment-stripped confidence score + behavioral parity matrix
    const refreshedMap = buildRepoMap(repoDir, { ecosystem: ecosystem || plan?.ecosystem });
    const confidence = evaluateTestConfidence({
      repoDir,
      repoMap: refreshedMap,
      plan,
      threshold,
      testFiles: writtenRelPaths,
      strictMethodTraceability: Boolean(strictMethodTraceability)
    });
    if (!confidence.ready) {
      rollbackFiles();
      priorFeedback = {
        attempt,
        stage: 'CONFIDENCE_BELOW_THRESHOLD',
        confidenceScore: confidence.confidenceScore,
        missingDimensions: confidence.missingDimensions,
        message: `Confidence score ${confidence.confidenceScore}% < ${threshold}% (missing: ${confidence.missingDimensions.join(', ')}).`
      };
      failedAttemptHistory.push(priorFeedback);
      trace.push({ attempt, passed: false, ...priorFeedback });
      continue;
    }

    // Sensor 5 (Principle P12 / ONT-C08): Semantic Call-Site Mutation Sensitivity Check (fail-closed!)
    let mutationCheck = { status: 'SKIPPED', passed: true, mutantsInjected: 0, mutantsKilled: 0, stillbornCount: 0, mutantResults: [] };
    const effectiveMutantProbe = typeof mutationTestProbe === 'function' ? mutationTestProbe : enableMutationCheck ? baselineTestProbe : null;
    if ((enableMutationCheck || typeof mutationTestProbe === 'function') && typeof effectiveMutantProbe === 'function') {
      mutationCheck = await runCallSiteMutationCheck({
        repoDir,
        methodParamContext: ctx?.methodParamContext || plan?.methodParamContext || null,
        testProbe: effectiveMutantProbe,
        maxMutants: 2,
        coverageEvidence: confidence?.behavioralParityMatrix?.nativeCoverage || null
      });
      if (!mutationCheck.passed) {
        rollbackFiles();
        priorFeedback = {
          attempt,
          stage: 'MUTATION_SENSITIVITY_FAILED',
          status: mutationCheck.status,
          mutantsInjected: mutationCheck.mutantsInjected,
          mutantsKilled: mutationCheck.mutantsKilled,
          stillbornCount: mutationCheck.stillbornCount || 0,
          mutantResults: mutationCheck.mutantResults,
          message: `Principle P12 / ONT-C08 (${mutationCheck.status}): ${mutationCheck.reason || `0/${mutationCheck.mutantsInjected} call-site mutants killed`} — strengthen assertions so behavioral breakage at the library call site fails the tests.`
        };
        failedAttemptHistory.push(priorFeedback);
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

/**
 * Meta JiTTest ("Just-in-Time Catching Tests") Post-Patch Synthesis Packet (v6.0-C).
 *
 * Triggered AFTER a high-blast Track D / Track E remediation patch passes baseline tests.
 * Uses a 3-Zone Static-Prefix-First layout (KV-cache friendly, routed strictly to Tier 2)
 * combining the actual post-patch `gitDiff`, 0-token `abiDiff` breaking deltas, and
 * `codeGraphContext` call sites to generate targeted catching tests that hunt subtle
 * behavioral regressions missed by pre-patch unit tests.
 */
export function buildJitCatchingTestPacket({
  repoDir = null,
  cveId,
  packageKey,
  fromVersion = null,
  toVersion = null,
  ecosystem = 'unknown',
  gitDiff = '',
  abiDiff = null,
  codeGraphContext = null,
  blastScore = 0,
  track = 'MAJOR_UPGRADE_DEEP_DIVE'
} = {}) {
  const breakingDeltas = Array.isArray(abiDiff?.impactedCallSites)
    ? abiDiff.impactedCallSites
    : Array.isArray(abiDiff?.breakingChanges)
      ? abiDiff.breakingChanges
      : [];
  const callSites = Array.isArray(codeGraphContext?.callSiteGraph)
    ? codeGraphContext.callSiteGraph
    : [];
  const shouldTrigger =
    Number(blastScore || 0) >= 40 ||
    breakingDeltas.length > 0 ||
    String(track || '').toUpperCase() === 'MAJOR_UPGRADE_DEEP_DIVE' ||
    String(track || '').toUpperCase() === 'NO_FIX_REMEDIATION_PLAN';

  const staticPrefix = [
    '[META JITTEST CATCHING TEST PACKET — STATIC PREFIX]',
    'Role: Adversarial Just-in-Time Catching Test Generator (Tier-2 Inferential).',
    'Objective: Synthesize 2-5 concise, deterministic catching tests targeting ONLY the post-patch diff and ABI/behavioral delta to catch silent regressions (nullability, serialization format, exception type, default timeout/SSL, coercion drift) that passed pre-existing baseline tests.',
    'Hard Rules:',
    '  1. ZERO network calls — mock/stub all external dependencies at the architectural seam.',
    '  2. Each catching test MUST assert a concrete behavioral invariant tied to an observed diff hunk or ABI delta.',
    '  3. Include structured rationale headers (CVE, Diff-Target, ABI-Delta, Regression-Hypothesis).',
    '  4. Never weaken or modify sealed baseline tests (GR-002 / GR-010v2).'
  ].join('\n');

  const sharedContext = [
    '--- SHARED REMEDIATION CONTEXT ---',
    `CVE: ${cveId || 'UNKNOWN'} | Ecosystem: ${ecosystem} | Package: ${packageKey || 'unknown'} (${fromVersion || '?'} -> ${toVersion || '?'})`,
    `Track: ${track} | Structural Blast Score: ${blastScore} | Triggered: ${shouldTrigger ? 'YES' : 'OPTIONAL'}`
  ].join('\n');

  const volatileTail = [
    '--- VOLATILE POST-PATCH DIFF & ABI DELTA ---',
    `ABI Breaking / Impacted Deltas (${breakingDeltas.length}):`,
    ...(breakingDeltas.length > 0
      ? breakingDeltas.slice(0, 12).map((d) => `  - ${d.kind || d.changeKind || 'DELTA'}: ${d.symbol || d.signature || d.libraryMethod || JSON.stringify(d).slice(0, 140)}`)
      : ['  - None reported by static ABI differ; focus on semantic/runtime behavior changes in the diff.']),
    `Code-Graph Call Sites (${callSites.length}):`,
    ...(callSites.slice(0, 8).map(
      (cs) => `  - ${cs.file}:${cs.line} -> ${cs.libraryClass || ''}.${cs.libraryMethod || ''}(${(cs.args || []).map((a) => a.raw || a.inferredKind).join(', ')})`
    )),
    `Post-Patch Git Diff (Bounded <= 3500 chars):\n${String(gitDiff || '(no diff provided)').slice(0, 3500)}`
  ].join('\n');

  const compactPromptDigest = [staticPrefix, sharedContext, volatileTail].join('\n');

  return {
    schemaVersion: '1.0',
    mode: 'META_JITTEST_CATCHING_TEST',
    modelTier: 'TIER_2_SYNTHESIS',
    shouldTrigger,
    repoDir: repoDir ? path.resolve(repoDir) : null,
    cveId: cveId || null,
    packageKey: packageKey || null,
    fromVersion,
    toVersion,
    ecosystem,
    blastScore: Number(blastScore || 0),
    abiDeltaCount: breakingDeltas.length,
    callSiteCount: callSites.length,
    staticPrefixHash: crypto.createHash('sha256').update(staticPrefix).digest('hex').slice(0, 16),
    compactPromptDigest
  };
}
