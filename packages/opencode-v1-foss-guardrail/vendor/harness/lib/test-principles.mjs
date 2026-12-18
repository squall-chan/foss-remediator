import { TRACKS } from './state-machine.mjs';
import { mdTableRow, normalizeMarkdown } from './markdown-lint.mjs';

/**
 * 12 Industry-Best Testing Design Principles for Regulated FOSS Vulnerability Remediation.
 * Synthesized from ISTQB, Michael Feathers, Gerard Meszaros (xUnit Patterns), Martin Fowler,
 * Google SWE / TotT, Pact, Metamorphic/Property-Based Testing, Differential Testing,
 * Meta TestGen-LLM (2024) & ACH Mutation-Guided Hardening (2025), OWASP ASVS, and NIST SSDF.
 */
export const TESTING_PRINCIPLES = Object.freeze([
  {
    code: 'P1',
    name: 'Behavior-First, Never Implementation-First',
    origin: 'Google SWE / Fowler / Feathers',
    rule: 'Assert observable public contracts (return values, HTTP status/JSON, state mutations, thrown exceptions, outbound wire calls) — never private library internals.'
  },
  {
    code: 'P2',
    name: 'Sociable Boundary Testing & Real Target Library',
    origin: 'Fowler Sociable Unit Tests / Freeman-Pryce Mock Isolation (GR-010)',
    rule: 'Execute the REAL target FOSS library under upgrade/removal; isolate ONLY external non-deterministic I/O collaborators (DBs, HTTP, MQ, FS) via test doubles or loopback stubs.'
  },
  {
    code: 'P3',
    name: 'Zero Static Templates — Mandatory Context-Backed LLM Synthesis & Structured Developer Comments',
    origin: 'Code-Graph Context Testing (RepoGraph / GraphCoder) + Explainable Test Architecture',
    rule: 'NEVER use static test templates, generic scaffolds, or hardcoded demo inputs. Every generated test case MUST be synthesized by an LLM fed with exact repo code snippets (enclosingMethod -> libraryClass.libraryMethod(args/options) -> downstream return-value usage/exceptions), full CVE report context, and major-upgrade failure modes — AND MUST include structured context-rich developer comments (@cve, @call-site, @return-contract, @failure-mode, @principles, @rationale) explaining the rationale.'
  },
  {
    code: 'P4',
    name: 'Equivalence Partitioning & Boundary Value Analysis on Real Parameter Domains',
    origin: 'ISTQB EP / BVA',
    rule: 'For every parameter and option flag flowing into the library call, test nominal domain (exact repo DTO fields), boundary edges (empty, max, BigDecimal precision, UTF-8, explicit vs default options), and malformed/null inputs.'
  },
  {
    code: 'P5',
    name: 'Call-Site Control-Flow & Branch Pinning',
    origin: 'ISTQB Decision Table & Branch Testing',
    rule: 'Pin every conditional guard, fallback branch, and catch/except handler surrounding the target library call in the enclosing method.'
  },
  {
    code: 'P6',
    name: 'Characterization & Approval / Golden-Master Locking',
    origin: 'Michael Feathers / Llewellyn Falco (GR-002)',
    rule: 'Capture and verify exact baseline behavior on unmodified code first, then SHA-256 seal baseline tests before mutating manifests or source files.'
  },
  {
    code: 'P7',
    name: 'Differential Parity Testing',
    origin: 'Differential / Migration Verification',
    rule: 'Feed identical repo-grounded input matrices through Baseline vs. Upgraded/Replaced implementation, proving 0 unintended behavioral drift on safe inputs and intentional rejection on exploit inputs.'
  },
  {
    code: 'P8',
    name: 'Metamorphic & Property-Based Invariants',
    origin: 'Metamorphic Testing / QuickCheck / Hypothesis',
    rule: 'Where wording or attribute order legitimately evolves across versions, assert semantic invariants (parse/serialize round-trip, idempotency, financial conservation, schema preservation).'
  },
  {
    code: 'P9',
    name: 'Protocol & Wire-Contract Seams',
    origin: 'Feathers Seams / Pact Consumer-Driven Contracts',
    rule: 'For HTTP/network/crypto/DB libraries (especially Track E swaps), lock exact outbound wire contracts (verb, path/query encoding, auth headers, TLS/redirect/timeout options, non-2xx error mapping) via loopback stubs.'
  },
  {
    code: 'P10',
    name: 'CVE-Driven Dual-Mode Security Regression & Absence Proof',
    origin: 'OWASP ASVS / NIST SSDF PW.4 & RV.1',
    rule: 'Derive an offline, deterministic exploit payload from the CVE/CWE mechanics + call-site parameter flow (FOSS_VERIFY_EXPLOITS) or prove runtime absence post-removal (FOSS_VERIFY_REMOVED).'
  },
  {
    code: 'P11',
    name: 'FIRST & Zero-Smell Test Hygiene',
    origin: 'FIRST Principles / Meszaros xUnit Test Patterns',
    rule: 'Tests must be Fast, Independent, Repeatable (100% offline), Self-validating (explicit assertions, zero Mystery Guest), Timely, and idiomatic to the repo test framework.'
  },
  {
    code: 'P12',
    name: 'Mutation- & Sensitivity-Guided Strength Verification',
    origin: 'Meta TestGen-LLM (2024) / Meta ACH (2025)',
    rule: 'Generated tests for Track D, Track E, and uncovered KEV/CRITICAL Track C must prove sensitivity by killing >= 1 targeted synthetic call-site mutant inside a rollback sandbox.'
  }
]);

export const TESTING_PRINCIPLE_BY_CODE = Object.freeze(
  Object.fromEntries(TESTING_PRINCIPLES.map((p) => [p.code, p]))
);

/**
 * Mandatory Structured Developer Comment Contract for every LLM-synthesized test file & test case.
 * Ensures any developer reading or maintaining the test can immediately trace WHY the test exists,
 * WHICH exact production call site & return consumer it pins, and WHAT upgrade regression/exploit it prevents.
 */
export const STRUCTURED_TEST_COMMENT_CONTRACT = Object.freeze({
  requiredTags: ['CVE', 'Call-Site', 'Return-Contract', 'Failure-Mode', 'Principles', 'Rationale'],
  fields: [
    {
      tag: 'CVE',
      syntax: '@cve / CVE:',
      description: 'CVE ID, package & version jump (installed -> target), severity & CWE.'
    },
    {
      tag: 'Call-Site',
      syntax: '@call-site / Call-Site:',
      description: 'Exact production file:line, enclosing method signature, invoked library method & passed parameters/options.'
    },
    {
      tag: 'Return-Contract',
      syntax: '@return-contract / Return-Contract:',
      description: 'Exact downstream return-value usage (accessed keys/properties, expected types, numeric precision, null/empty guards).'
    },
    {
      tag: 'Failure-Mode',
      syntax: '@failure-mode / Failure-Mode:',
      description: 'Concrete major-upgrade failure mode code(s) or CVE exploit mechanics guarded by this test.'
    },
    {
      tag: 'Principles',
      syntax: '@principles / Principles:',
      description: 'Applied SOTA testing design principles (P1-P12) & mock-isolation boundary (external mocks only, real target library).'
    },
    {
      tag: 'Rationale',
      syntax: '@rationale / Rationale:',
      description: 'Plain-English explanation for developers of WHY this assertion guarantees before == after behavior and what production outage it catches if it fails.'
    }
  ]
});

/**
 * Generates an idiomatic native-language example of the required structured developer comment header
 * grounded in THIS repository's actual CVE, call site, return usage, and matched failure mode.
 */
export function buildStructuredCommentExample({
  ecosystem = 'java-maven',
  cveId = 'CVE-XXXX-XXXX',
  packageKey = 'library',
  installedVersion = '1.0.0',
  targetVersion = '2.0.0',
  site = null,
  failureMode = null,
  principles = ['P1', 'P2', 'P3', 'P4', 'P6', 'P10']
} = {}) {
  const callSiteStr = site
    ? `${site.file}:${site.line} (${site.enclosingMethod?.signature || site.enclosingMethod?.fqcn || site.file} -> ${site.invocation?.libraryClass || packageKey}.${site.invocation?.libraryMethod || 'call'})`
    : `${packageKey} invocation in target repository`;
  const ru = site?.invocation?.returnUsage || {};
  const retStr =
    [
      ru.bindingVar ? `binding=${ru.bindingVar}` : null,
      ru.accessedKeysOrProps?.length ? `keys=[${ru.accessedKeysOrProps.join(', ')}]` : null,
      ru.expectedTypes?.length ? `types=[${ru.expectedTypes.join(', ')}]` : null
    ]
      .filter(Boolean)
      .join(', ') || 'Observable return value / HTTP response / thrown exception contract';
  const fmStr = failureMode
    ? `${failureMode.code} (${failureMode.category}): ${String(failureMode.concreteFailureMechanism || '').slice(0, 120)}`
    : `Prevent silent default, type, or exception regression across ${installedVersion} -> ${targetVersion || 'replacement'}`;

  const bodyLines = [
    `CVE: ${cveId} | ${packageKey} (${installedVersion} -> ${targetVersion || 'REMOVE/REPLACE'})`,
    `Call-Site: ${callSiteStr}`,
    `Return-Contract: ${retStr}`,
    `Failure-Mode: ${fmStr}`,
    `Principles: ${principles.join(', ')} (Real target library exercised; ONLY external I/O collaborators mocked)`,
    `Rationale: Locks baseline observable behavior before upgrade so CI immediately blocks PR merge if ${packageKey} changes return shapes, numeric precision, default options, or error handling.`
  ];

  if (ecosystem === 'python-pip') {
    return ['"""', ...bodyLines, '"""'].join('\n');
  }
  if (ecosystem === 'dotnet-nuget') {
    return ['/// <summary>', ...bodyLines.map((l) => `/// ${l}`), '/// </summary>'].join('\n');
  }
  if (ecosystem === 'go-mod' || ecosystem === 'rust-cargo') {
    return bodyLines.map((l) => `// ${l}`).join('\n');
  }
  if (ecosystem === 'ruby-bundler') {
    return bodyLines.map((l) => `# ${l}`).join('\n');
  }
  return ['/**', ...bodyLines.map((l) => ` * ${l}`), ' */'].join('\n');
}

/**
 * Maps a remediation track + risk profile to the exact subset of the 12 principles required.
 */
export function mapPrinciplesForTrack({ track, baselineCoverageRatio = 0, severity = null, kev = false, hasProtocolIo = false } = {}) {
  if (track === TRACKS.OPENVEX_NOT_AFFECTED) {
    return { intensity: 'NONE_OPENVEX', principles: [], requiresMutationCheck: false };
  }
  if (track === TRACKS.DEAD_DEPENDENCY_REMOVAL) {
    return { intensity: 'ABSENCE_ONLY', principles: ['P10', 'P11'], requiresMutationCheck: false };
  }
  if (track === TRACKS.MAJOR_UPGRADE_DEEP_DIVE) {
    const codes = hasProtocolIo
      ? ['P1', 'P2', 'P3', 'P4', 'P5', 'P6', 'P7', 'P8', 'P9', 'P10', 'P11', 'P12']
      : ['P1', 'P2', 'P3', 'P4', 'P5', 'P6', 'P7', 'P8', 'P10', 'P11', 'P12'];
    return { intensity: 'FULL_MAJOR_UPGRADE', principles: codes, requiresMutationCheck: true };
  }
  if (track === TRACKS.NO_FIX_REMEDIATION_PLAN) {
    return {
      intensity: 'FULL_REPLACEMENT_SEAM',
      principles: ['P1', 'P2', 'P3', 'P4', 'P5', 'P6', 'P7', 'P8', 'P9', 'P10', 'P11', 'P12'],
      requiresMutationCheck: true
    };
  }
  const sev = String(severity || '').toUpperCase();
  if (Number(baselineCoverageRatio || 0) === 0 && (Boolean(kev) || sev === 'CRITICAL' || sev === 'HIGH')) {
    return {
      intensity: 'TARGETED_UNCOVERED_HIGH_RISK_MINOR',
      principles: ['P1', 'P2', 'P3', 'P4', 'P5', 'P6', 'P10', 'P11', ...(kev || sev === 'CRITICAL' ? ['P12'] : [])],
      requiresMutationCheck: Boolean(kev) || sev === 'CRITICAL'
    };
  }
  return { intensity: 'EXISTING_SEALED_SUITE', principles: ['P6'], requiresMutationCheck: false };
}

function buildParamPartitionsForSite(site) {
  const partitions = [];
  const encParams = site.enclosingMethod?.params || [];
  const callArgs = site.invocation?.args || [];
  const optKeys = site.invocation?.optionKeys || [];
  const dtoSchemas = site.dtoSchemas || [];

  for (const p of encParams) {
    const matchingDto = dtoSchemas.find((d) => p.type && d.name && p.type.includes(d.name));
    const fieldSummary = matchingDto?.fields?.length
      ? `DTO fields: ${matchingDto.fields.map((f) => `${f.type || ''} ${f.name}`.trim()).join(', ')}`
      : null;
    partitions.push({
      paramName: p.name,
      declaredType: p.type || 'dynamic',
      annotations: p.annotations || [],
      dtoFields: fieldSummary,
      requiredCases: [
        `Nominal valid ${p.name}${fieldSummary ? ` (${fieldSummary})` : ''}`,
        `Boundary edge (empty/min/max/precision/UTF-8) for ${p.name}`,
        `Invalid/null/malformed ${p.name} preserving exact error contract`
      ]
    });
  }

  for (const arg of callArgs) {
    if (arg.inferredKind === 'options_obj' || arg.inferredKind === 'keyword_arg') {
      partitions.push({
        paramName: arg.keywordName || `arg[${arg.pos}]_options`,
        declaredType: arg.inferredKind,
        optionKeys: arg.optionKeys || (arg.keywordName ? [arg.keywordName] : []),
        requiredCases: [
          `Verify exact behavior of configured option(s): ${(arg.optionKeys || [arg.keywordName]).filter(Boolean).join(', ')}`,
          `Verify default vs. explicit option parity after upgrade/replacement`
        ]
      });
    } else if (encParams.length === 0) {
      partitions.push({
        paramName: `arg[${arg.pos}] (${arg.expr})`,
        declaredType: arg.inferredKind,
        requiredCases: [
          `Nominal value matching call expression "${arg.expr}"`,
          `Boundary / malformed input edge case for "${arg.expr}"`
        ]
      });
    }
  }

  if (optKeys.length > 0 && !partitions.some((p) => p.optionKeys?.length)) {
    partitions.push({
      paramName: 'library_options',
      declaredType: 'options',
      optionKeys: optKeys,
      requiredCases: [`Preserve semantics for option keys [${optKeys.join(', ')}]`]
    });
  }
  return partitions;
}

/**
 * Generates concrete, 100% repo-specific, method-and-parameter-grounded test obligations
 * anchored to `code-graph.sqlite`'s `methodParamContext` + CVE report + the 12 Testing Principles.
 * NEVER emits hardcoded demo strings or generic templates.
 */
export function buildMethodParamTestRequirements({
  cveId,
  packageKey,
  installedVersion,
  targetVersion,
  track,
  severity = null,
  kev = false,
  cweId = null,
  cveDescription = null,
  breakingChanges = [],
  methodParamContext = null,
  majorUpgradeFailureModes = null,
  baselineCoverageRatio = 0,
  reachabilityDossier = null,
  bankApprovedAlt = null
} = {}) {
  const sites = methodParamContext?.callSiteGraph || [];
  const hasProtocolIo = sites.some((s) =>
    /http|client|request|axios|fetch|socket|urllib|rest|webclient|ssl|tls|jdbc|sql|redis|kafka/i.test(
      `${s.invocation?.libraryClass || ''} ${s.invocation?.libraryMethod || ''} ${(s.invocation?.optionKeys || []).join(' ')}`
    )
  );
  const principlePlan = mapPrinciplesForTrack({ track, baselineCoverageRatio, severity, kev, hasProtocolIo });
  const requirements = [];
  let seq = 1;
  const nextId = () => `REQ-${String(cveId || 'CVE').replace(/[^A-Za-z0-9]+/g, '_')}-${String(seq++).padStart(2, '0')}`;

  // Deduplicate sites by (enclosingMethodFqcn, libraryClass.libraryMethod) so repeated lines don't spam duplicate requirements
  const seenMethodTargets = new Set();
  for (const site of sites) {
    const inv = site.invocation || {};
    const enc = site.enclosingMethod || {};
    const dedupKey = `${enc.fqcn || site.file}::${inv.libraryClass || packageKey}.${inv.libraryMethod || ''}`;
    if (seenMethodTargets.has(dedupKey)) continue;
    seenMethodTargets.add(dedupKey);

    const partitions = buildParamPartitionsForSite(site);
    const mocks = (site.diCollaboratorsToMock || []).map((d) => `${d.fieldType} ${d.fieldName}`);
    const retUsage = inv.returnUsage || {};
    const retKeys = retUsage.accessedKeysOrProps || [];
    const retTypes = retUsage.expectedTypes || [];
    const retDownstream = (retUsage.downstreamLines || []).map((d) => `L${d.line}: ${d.code}`);
    const retSummary =
      retKeys.length > 0 || retTypes.length > 0 || retDownstream.length > 0
        ? ` and verify downstream return-value consumption (${[
            retUsage.bindingVar ? `var=${retUsage.bindingVar}` : retUsage.returnedDirectly ? 'returned_directly' : null,
            retKeys.length ? `keys/props=[${retKeys.join(', ')}]` : null,
            retTypes.length ? `types=[${retTypes.join(', ')}]` : null
          ]
            .filter(Boolean)
            .join(', ')})`
        : '';

    // 1. Method + Parameter + Return-Value Consumer Characterization & EP/BVA Requirement (P1, P2, P3, P4, P6, P7, P11)
    requirements.push({
      id: nextId(),
      siteKey: site.siteKey,
      file: site.file,
      line: site.line,
      enclosingMethodFqcn: enc.fqcn || site.file,
      enclosingSignature: enc.signature || null,
      libraryTarget: `${inv.libraryClass || packageKey}.${inv.libraryMethod}(arity=${inv.argArity ?? 0})`,
      entryChains: site.entryChains || [],
      principles: ['P1', 'P2', 'P3', 'P4', 'P6', 'P7', 'P11'].filter((p) => principlePlan.principles.includes(p)),
      dimension: 'BOUNDARY_HAPPY_PATH',
      priority: 'P0',
      parameterPartitions: partitions,
      collaboratorsToMock: mocks,
      returnBinding: inv.returnBinding || null,
      returnUsage: {
        bindingVar: retUsage.bindingVar || null,
        returnedDirectly: Boolean(retUsage.returnedDirectly),
        usageKinds: retUsage.usageKinds || [],
        accessedKeysOrProps: retKeys,
        expectedTypes: retTypes,
        nullGuards: retUsage.nullGuards || [],
        downstreamLines: retDownstream.slice(0, 6)
      },
      objective: `Characterize ${enc.fqcn || site.file} invoking ${inv.libraryClass}.${inv.libraryMethod} (${inv.exactCallText}) across nominal and boundary parameter partitions using real ${packageKey}${mocks.length ? ` while mocking only [${mocks.join(', ')}]` : ''}${retSummary}.`,
      verificationOracle: `Exact return/output parity${inv.returnBinding ? ` on "${inv.returnBinding}"` : ''}${retKeys.length ? ` including keys/props [${retKeys.join(', ')}]` : ''}${retTypes.length ? ` & runtime types [${retTypes.join(', ')}]` : ''} before & after change with 0 target-library mocks (GR-010v2).`
    });

    // 2. Branch & Exception Contract Requirement (P4, P5, P8)
    if ((inv.caughtExceptions || []).length > 0 || (inv.branchGuards || []).length > 0) {
      requirements.push({
        id: nextId(),
        siteKey: site.siteKey,
        file: site.file,
        line: site.line,
        enclosingMethodFqcn: enc.fqcn || site.file,
        libraryTarget: `${inv.libraryClass || packageKey}.${inv.libraryMethod}`,
        principles: ['P3', 'P4', 'P5', 'P8'].filter((p) => principlePlan.principles.includes(p)),
        dimension: 'EDGE_AND_ERROR_CONTRACT',
        priority: 'P0',
        caughtExceptions: inv.caughtExceptions || [],
        branchGuards: inv.branchGuards || [],
        objective: `Pin call-site control-flow branches (${(inv.branchGuards || []).slice(0, 3).join('; ') || 'error path'}) and exception handlers (${(inv.caughtExceptions || []).join(', ') || 'invalid input'}) around ${inv.libraryClass}.${inv.libraryMethod}.`,
        verificationOracle: `Identical exception class / HTTP error contract and semantic invariant preservation across all branches.`
      });
    }

    // 3. Wire / Protocol Seam Requirement for I/O libraries or Track E (P2, P9)
    if (track === TRACKS.NO_FIX_REMEDIATION_PLAN || hasProtocolIo) {
      requirements.push({
        id: nextId(),
        siteKey: site.siteKey,
        file: site.file,
        line: site.line,
        enclosingMethodFqcn: enc.fqcn || site.file,
        libraryTarget: `${inv.libraryClass || packageKey}.${inv.libraryMethod}`,
        principles: ['P2', 'P3', 'P7', 'P9'].filter((p) => principlePlan.principles.includes(p)),
        dimension: 'WIRE_CONTRACT_SEAM',
        priority: 'P0',
        optionKeys: inv.optionKeys || [],
        replacementTarget: bankApprovedAlt?.verifiedInNexus ? `${bankApprovedAlt.approvedPkg}@${bankApprovedAlt.goldenVersion}` : null,
        objective: `Lock outbound protocol/wire contract (verb, path/query, headers, option keys [${(inv.optionKeys || []).join(', ') || 'defaults'}], non-2xx handling) for ${enc.fqcn} via in-process loopback stub so ${packageKey} can be upgraded/swapped losslessly.`,
        verificationOracle: `Byte/schema-equivalent outbound request and response/error translation on loopback stub.`
      });
    }
  }

  // 4. Breaking API Delta & Deep Major-Upgrade Failure-Mode Requirements (Track D — P3, P4, P5, P7, P8, P9, P12)
  if (track === TRACKS.MAJOR_UPGRADE_DEEP_DIVE || (majorUpgradeFailureModes?.failureModes?.length > 0 && track === TRACKS.NO_FIX_REMEDIATION_PLAN)) {
    const fmList = majorUpgradeFailureModes?.failureModes || [];
    if (fmList.length > 0) {
      for (const fm of fmList.slice(0, 6)) {
        requirements.push({
          id: nextId(),
          siteKey: sites[0]?.siteKey || null,
          file: sites[0]?.file || null,
          enclosingMethodFqcn: sites[0]?.enclosingMethod?.fqcn || null,
          libraryTarget: `${packageKey} (${installedVersion} -> ${targetVersion || 'REPLACE'})`,
          failureModeCode: fm.code,
          failureModeCategory: fm.category,
          principles: (fm.requiredSotaTestPatterns || ['P3', 'P7', 'P8']).filter((p) => principlePlan.principles.includes(p)),
          dimension: 'BREAKING_API_DELTA',
          priority: fm.severity === 'CRITICAL' ? 'P0' : 'P1',
          breakingDeltas: fm.mustAssert || [],
          objective: `[${fm.code} | ${fm.category}] Guard against upgrade failure mode: ${fm.concreteFailureMechanism}`,
          verificationOracle: (fm.mustAssert || ['Compiles cleanly and preserves exact runtime semantics under upgraded major API.']).join(' ')
        });
      }
    } else if (track === TRACKS.MAJOR_UPGRADE_DEEP_DIVE) {
      const deltas = breakingChanges.length > 0
        ? breakingChanges
        : [`Major upgrade behavioral compatibility for ${packageKey} (${installedVersion} -> ${targetVersion}) across discovered call sites`];
      requirements.push({
        id: nextId(),
        siteKey: sites[0]?.siteKey || null,
        file: sites[0]?.file || null,
        enclosingMethodFqcn: sites[0]?.enclosingMethod?.fqcn || null,
        libraryTarget: `${packageKey} (${installedVersion} -> ${targetVersion})`,
        principles: ['P3', 'P7', 'P8'].filter((p) => principlePlan.principles.includes(p)),
        dimension: 'BREAKING_API_DELTA',
        priority: 'P0',
        breakingDeltas: deltas,
        objective: `Verify exact repo call-site compatibility against breaking API deltas: ${deltas.join('; ')}.`,
        verificationOracle: `Clean compilation and differential behavioral parity on all safe repo inputs.`
      });
    }
  }

  // 5. CVE-Driven Offline Exploit Regression or Post-Removal Proof (P10)
  const attackPath = reachabilityDossier?.verified && reachabilityDossier?.verdict === 'CONFIRMED_EXPLOITABLE'
    ? reachabilityDossier.attackPath
    : null;
  requirements.push({
    id: nextId(),
    siteKey: sites[0]?.siteKey || null,
    file: sites[0]?.file || null,
    enclosingMethodFqcn: sites[0]?.enclosingMethod?.fqcn || null,
    libraryTarget: `${packageKey}@${installedVersion}`,
    principles: ['P10', 'P11'].filter((p) => principlePlan.principles.includes(p)),
    dimension: 'EXPLOIT_OR_REMOVAL_PROOF',
    priority: 'P0',
    cveContext: {
      cveId,
      cweId: cweId || null,
      cveDescription: cveDescription || null,
      confirmedAttackPath: attackPath
    },
    objective:
      track === TRACKS.NO_FIX_REMEDIATION_PLAN || track === TRACKS.DEAD_DEPENDENCY_REMOVAL
        ? `Prove ${packageKey} is completely absent from runtime classpath/module graph when FOSS_VERIFY_REMOVED=true.`
        : `Exercise an offline, deterministic ${cveId}${cweId ? ` (${cweId})` : ''} exploit/abuse payload through ${sites[0]?.enclosingMethod?.fqcn || packageKey}${attackPath?.suggestedOfflineExploitPayload ? ` (payload hint: ${attackPath.suggestedOfflineExploitPayload})` : ''} and assert neutralization when FOSS_VERIFY_EXPLOITS=true.`,
    verificationOracle:
      track === TRACKS.NO_FIX_REMEDIATION_PLAN || track === TRACKS.DEAD_DEPENDENCY_REMOVAL
        ? 'Runtime class/module lookup fails cleanly post-removal.'
        : 'Attack vector rejected offline with 0 side effects or loopback canary hits.'
  });

  // 6. Mutation-Guided Strength Gate (P12)
  if (principlePlan.requiresMutationCheck && sites.length > 0) {
    requirements.push({
      id: nextId(),
      siteKey: sites[0].siteKey,
      file: sites[0].file,
      enclosingMethodFqcn: sites[0].enclosingMethod?.fqcn || null,
      libraryTarget: `${sites[0].invocation?.libraryClass}.${sites[0].invocation?.libraryMethod}`,
      principles: ['P12'],
      dimension: 'MUTATION_STRENGTH_GATE',
      priority: 'P0',
      objective: `Prove generated tests actually assert call-site behavior by killing >= 1 targeted synthetic mutant injected at ${sites[0].file}:${sites[0].line} inside a rollback sandbox.`,
      verificationOracle: 'mutantsKilled >= 1 && rollback clean before GR-002 baseline seal.'
    });
  }

  return {
    schemaVersion: '2.0.0',
    cveId,
    packageKey,
    installedVersion,
    targetVersion: targetVersion || null,
    track,
    intensity: principlePlan.intensity,
    requiresMutationCheck: principlePlan.requiresMutationCheck,
    principlesApplied: principlePlan.principles.map((code) => TESTING_PRINCIPLE_BY_CODE[code]).filter(Boolean),
    principleCodes: principlePlan.principles,
    discoveredCallSiteCount: sites.length,
    distinctLibraryMethods: methodParamContext?.distinctLibraryMethods || [],
    requirements
  };
}

/**
 * Renders a concise, 100% repo-specific `TEST_SYNTHESIS_BRIEF.md` (zero generic boilerplate)
 * guiding `@foss-test-architect` or a human engineer when running headless without an inline LLM callback.
 */
export function renderRepoSpecificTestBriefMarkdown({ brief, methodParamContext = null, existingTestExemplar = null, majorUpgradeFailureModes = null } = {}) {
  const sites = methodParamContext?.callSiteGraph || [];
  const lines = [
    `# Repo-Specific Test Synthesis Brief — ${brief.cveId} (\`${brief.packageKey}@${brief.installedVersion}\`)`,
    '',
    '> **Zero Static Templates Policy (`GR-010v2` / `P3`):** Test case generation MUST NEVER use static templates or boilerplate scaffolds. Every test MUST be synthesized by an LLM using the exact repository code snippets, method signatures, parameter domains, return-value downstream consumers, major-upgrade failure modes, DTOs, and CVE mechanics below — AND MUST carry structured context-rich developer rationale comments (`CVE`, `Call-Site`, `Return-Contract`, `Failure-Mode`, `Principles`, `Rationale`).',
    '',
    `- **Track:** \`${brief.track}\` | **Intensity:** \`${brief.intensity}\` | **Mutation Gate (\`P12\`):** ${brief.requiresMutationCheck ? '**REQUIRED (`mutantsKilled >= 1`)**' : 'Optional'}`,
    `- **Discovered Call Sites:** **${sites.length}** | **Distinct Library Methods:** ${(brief.distinctLibraryMethods || []).map((m) => `\`${m}\``).join(', ') || 'None detected statically'}`,
    `- **Repo Test Style Exemplar:** ${existingTestExemplar ? `\`${existingTestExemplar.file}\` (${existingTestExemplar.detectedFramework}; mocks: ${existingTestExemplar.detectedMockTools.join(', ') || 'none'})` : 'Follow idiomatic native framework conventions'}`,
    '',
    '## 1. Applicable Industry Testing Principles',
    '| Code | Principle | Rule Applied |',
    '| :---: | :--- | :--- |',
    ...(brief.principlesApplied || []).map((p) => mdTableRow([`**${p.code}**`, p.name, p.rule])),
    '',
    '## 2. Exact Repository Call-Site, Parameter & Return-Value Usage Anatomy (from `code-graph.sqlite`)',
    ''
  ];

  if (sites.length === 0) {
    lines.push('- No direct source call sites found in `code-graph.sqlite` (check transitive/config wiring or runtime trace).', '');
  } else {
    lines.push(
      '| Call Site | Enclosing Method | Library Method & Arity | Args / Option Keys | Return Binding & Downstream Usage | Caught Exceptions / Guards | Collaborators Safe to Mock |',
      '| :--- | :--- | :--- | :--- | :--- | :--- | :--- |'
    );
    for (const s of sites.slice(0, 10)) {
      const inv = s.invocation || {};
      const argDesc = (inv.args || []).map((a) => `${a.expr} (${a.inferredKind})`).join(', ') || 'none';
      const ru = inv.returnUsage || {};
      const retDesc = [
        inv.returnBinding ? `\`${inv.returnBinding}\`` : null,
        ru.accessedKeysOrProps?.length ? `keys:[${ru.accessedKeysOrProps.join(', ')}]` : null,
        ru.expectedTypes?.length ? `types:[${ru.expectedTypes.join(', ')}]` : null,
        ru.usageKinds?.length ? ru.usageKinds.join(', ') : null
      ]
        .filter(Boolean)
        .join(' / ') || '-';
      const exDesc = [...(inv.caughtExceptions || []), ...(inv.branchGuards || []).slice(0, 2)].join('; ') || '-';
      const diDesc = (s.diCollaboratorsToMock || []).map((d) => `${d.fieldType} ${d.fieldName}`).join(', ') || 'none';
      lines.push(
        mdTableRow([
          `\`${s.file}:${s.line}\``,
          `\`${s.enclosingMethod?.signature || s.enclosingMethod?.fqcn || s.file}\``,
          `\`${inv.libraryClass}.${inv.libraryMethod}\` (${inv.argArity ?? 0})`,
          argDesc,
          retDesc,
          exDesc,
          diDesc
        ])
      );
    }
    lines.push('');
  }

  if (majorUpgradeFailureModes?.failureModes?.length > 0) {
    lines.push(
      '## 2B. Library Major-Version Upgrade Failure Modes Intersected With This Repo',
      '| Code | Category | Severity | SOTA Patterns | Failure Mechanism & Must-Assert Contract |',
      '| :--- | :--- | :---: | :---: | :--- |',
      ...majorUpgradeFailureModes.failureModes.map((fm) =>
        mdTableRow([
          `**${fm.code}**`,
          `\`${fm.category}\``,
          fm.severity,
          (fm.requiredSotaTestPatterns || []).join(', '),
          `${fm.concreteFailureMechanism} *(Assert: ${(fm.mustAssert || []).slice(0, 2).join(' ; ')})*`
        ])
      ),
      ''
    );
  }

  lines.push(
    '## 3. Method- & Parameter-Specific Test Requirements Matrix',
    '| ID | Dimension | Target Method / Library | Principles | Objective & Verification Oracle |',
    '| :--- | :--- | :--- | :---: | :--- |',
    ...(brief.requirements || []).map((r) =>
      mdTableRow([
        `\`${r.id}\``,
        `\`${r.dimension}\``,
        `\`${r.enclosingMethodFqcn || r.file || r.libraryTarget}\` -> \`${r.libraryTarget}\``,
        (r.principles || []).join(', '),
        `${r.objective} *(Oracle: ${r.verificationOracle})*`
      ])
    ),
    '',
    '## 4. Mandatory Structured Developer Comment Format (Explain Rationale on Every Test)',
    'Every LLM-generated test file and test case MUST include structured context-rich comments explaining the exact rationale so developers can immediately relate the test back to the production call site and CVE risk:',
    '',
    '| Comment Tag | What Developers Need to See |',
    '| :--- | :--- |',
    ...STRUCTURED_TEST_COMMENT_CONTRACT.fields.map((f) => mdTableRow([`\`${f.syntax}\``, f.description])),
    '',
    '```text',
    buildStructuredCommentExample({
      ecosystem: methodParamContext?.ecosystem || 'java-maven',
      cveId: brief.cveId,
      packageKey: brief.packageKey,
      installedVersion: brief.installedVersion,
      targetVersion: brief.targetVersion,
      site: sites[0] || null,
      failureMode: majorUpgradeFailureModes?.failureModes?.[0] || null,
      principles: brief.principleCodes || ['P1', 'P2', 'P3', 'P4', 'P6', 'P10']
    }),
    '```',
    ''
  );

  return normalizeMarkdown(lines.join('\n'));
}
