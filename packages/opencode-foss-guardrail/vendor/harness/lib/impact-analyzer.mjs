import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { getCoverageMap, queryDependencySlice } from './repo-map.mjs';
import { TRACKS, getStateDir, normalizeRelPath } from './state-machine.mjs';
import {
  computeArchitecturalImpact,
  renderArchitecturalImpactMarkdown
} from './architectural-narrative.mjs';
import { normalizeMarkdown } from './markdown-lint.mjs';
import { atomicWriteFileSync } from './perf-cache.mjs';
import {
  resolveGoldenApprovedReplacement,
  verifyReplacementLibraryAgainstNexus
} from './nexus-registry.mjs';
import { evaluateEolHorizon } from './sca-normalizer.mjs';
import { verifyExactCodeQuoteInRepo } from './semantic-reachability.mjs';
import { queryMethodParamContext } from './code-graph-sqlite.mjs';
import { estimateTokensFromText, selectModelForTask } from './inference-router.mjs';
import {
  analyzeMajorUpgradeFailureModes,
  renderMajorUpgradeFailureModesMarkdown
} from './major-upgrade-failure-modes.mjs';

function evidenceDir(repoDir, cveId) {
  const dir = path.join(getStateDir(repoDir), 'evidence', cveId);
  fs.mkdirSync(dir, { recursive: true });
  return dir;
}

/**
 * Track D (Major Upgrade): Deep-dive coverage & impact analysis + supplemented test case proposal.
 * Uses compact dependency-ranked repo-map slice instead of reading the whole repository.
 */
export function analyzeMajorUpgradeImpact({
  repoDir,
  repoMap,
  finding,
  reachability,
  apiDiffReport = null,
  precomputedSlice = null,
  scanContext = null,
  precomputedArchitecturalImpact = null
}) {
  const slice =
    precomputedSlice ||
    queryDependencySlice(repoMap, {
      repoDir,
      importPrefixes: finding.importPrefixes || [],
      symbolPatterns: finding.vulnerableSymbols || [],
      maxTokens: 1500,
      scanContext
    });

  const targetFiles = Array.from(
    new Set([
      ...slice.callSites.map((s) => s.file),
      ...(reachability?.evidence || []).map((e) => e.file)
    ])
  );

  const coverageGap = getCoverageMap(repoMap, targetFiles);
  const architecturalImpact =
    precomputedArchitecturalImpact ||
    computeArchitecturalImpact({
      repoMap,
      slice,
      reachability,
      finding,
      track: TRACKS.MAJOR_UPGRADE_DEEP_DIVE
    });
  const transitiveConflicts = (reachability?.transitiveParents || []).map((parent) => ({
    parentArtifact: parent,
    risk: 'MAJOR_BOUNDARY_CO_CONSUMER',
    guidance: `Verify ${parent} remains binary-compatible with ${finding.packageKey}:${finding.targetVersion} (check application config & framework loaders).`
  }));

  const breakingChanges = [...(finding.breakingChanges || [])];
  if (apiDiffReport) {
    for (const line of String(apiDiffReport).split(/\r?\n/)) {
      const trimmed = line.trim();
      if (trimmed) breakingChanges.push(`[Upstream API Diff] ${trimmed}`);
    }
  }

  let methodParamContext = null;
  try {
    if (repoDir && fs.existsSync(repoDir)) {
      methodParamContext = queryMethodParamContext(repoDir, {
        packageKey: finding.packageKey || null,
        importPrefixes: finding.importPrefixes || [],
        symbolPatterns: finding.vulnerableSymbols || [],
        cveId: finding.cveId || null,
        ecosystem: repoMap?.ecosystem || 'unknown',
        maxCallSites: 10,
        maxTokens: 2800,
        ensureBuilt: true
      });
    }
  } catch {
    methodParamContext = null;
  }

  const majorUpgradeFailureModes = analyzeMajorUpgradeFailureModes({
    packageKey: finding.packageKey || '',
    installedVersion: finding.installedVersion || null,
    targetVersion: finding.targetVersion || null,
    ecosystem: repoMap?.ecosystem || 'unknown',
    track: TRACKS.MAJOR_UPGRADE_DEEP_DIVE,
    cveId: finding.cveId || null,
    cweId: finding.iqDetail?.cwe || finding.cweId || null,
    cveDescription: finding.iqDetail?.description || finding.summary || null,
    breakingChanges,
    methodParamContext,
    reachability
  });

  const supplementedTestProposal = [];
  for (const ep of slice.reachingEndpoints) {
    supplementedTestProposal.push({
      category: 'BOUNDARY_GOLDEN_MASTER',
      target: ep.endpoint,
      file: ep.file,
      description: `Capture deterministic HTTP Golden Master snapshot for ${ep.endpoint} (valid input, boundary values, and invalid input error contract) before upgrading ${finding.packageKey}.`
    });
  }
  for (const uncovered of coverageGap.uncoveredFiles) {
    supplementedTestProposal.push({
      category: 'UNCOVERED_CALL_SITE_CHARACTERIZATION',
      target: uncovered,
      file: uncovered,
      description: `Zero existing test coverage detected for ${uncovered}. Add characterization tests covering serialization/deserialization invariants and null/malformed input handling.`
    });
  }
  supplementedTestProposal.push({
    category: 'SECURITY_EXPLOIT_REGRESSION',
    target: finding.cveId,
    file: targetFiles[0] || 'N/A',
    description: `Add safe offline exploit PoC regression test for ${finding.cveId} proving the vulnerable vector is rejected after upgrading to ${finding.targetVersion}.`
  });
  if (transitiveConflicts.length > 0) {
    supplementedTestProposal.push({
      category: 'FRAMEWORK_BOOTSTRAP_COMPATIBILITY',
      target: transitiveConflicts.map((c) => c.parentArtifact).join(', '),
      file: 'ApplicationContext',
      description: `Verify full framework context boot & property/config loading with upgraded ${finding.packageKey}:${finding.targetVersion} alongside co-consumers.`
    });
  }

  const outDir = evidenceDir(repoDir, finding.cveId);
  const markdownPath = path.join(outDir, 'COVERAGE_IMPACT_AND_TEST_PROPOSAL.md');

  const md = [
    `# Track D Major-Upgrade Coverage & Impact Deep-Dive — ${finding.cveId}`,
    '',
    `- **Package:** \`${finding.packageKey}\``,
    `- **Upgrade Path:** \`${finding.installedVersion}\` -> \`${finding.targetVersion}\` *(Major Version Jump)*`,
    `- **Target Call-Site Coverage Ratio:** **${Math.round(coverageGap.coverageRatio * 100)}%** (${coverageGap.coveredFiles.length}/${targetFiles.length} call-site files covered)`,
    `- **Structural Blast Risk Tier:** **${architecturalImpact.riskTier}** (Score: ${architecturalImpact.structuralBlastScore})`,
    `- **Source Map Slice Size:** ~${slice.estimatedTokens} tokens (truncated: ${slice.truncated})`,
    '',
    '## Plain-English Summary (What This Means for Your Team)',
    `- **Why we didn't just bump this automatically:** Going from \`${finding.installedVersion}\` to \`${finding.targetVersion}\` is a **major version jump**, which can change method signatures or default behavior in ways that silently break your app.`,
    `- **Where to look in our code:** Focus only on the **${targetFiles.length} affected file(s)** listed below (you do **not** need to rewrite the whole app).`,
    `- **How to upgrade safely in 3 steps:** (1) Add the proposed baseline tests below and confirm they **pass on the current code**, (2) bump \`${finding.packageKey}\` to \`${finding.targetVersion}\` and adjust only the affected call site(s), (3) re-run the same tests to prove behavior stayed identical.`,
    '',
    ...renderArchitecturalImpactMarkdown(architecturalImpact),
    '## 1. Affected Call Sites & Existing Test Coverage',
    ...(targetFiles.length > 0
      ? targetFiles.map((f) => `- \`${f}\` (existing tests: ${(coverageGap.details.find((d) => d.file === f)?.tests || []).join(', ') || 'NONE'})`)
      : ['- None directly in main source']),
    '',
    '### Reaching Entry Points',
    ...(slice.reachingEndpoints.length > 0
      ? slice.reachingEndpoints.map((e) => `- \`${e.endpoint}\` (\`${e.file}\`)`)
      : ['- No HTTP endpoint mapped; verify batch/CLI/service callers.']),
    '',
    '## 2. Breaking API & Behavioral Changes',
    ...(breakingChanges.length > 0
      ? breakingChanges.map((b) => `- ${b}`)
      : ['- Review upstream release notes for breaking constructor/signature changes.']),
    '',
    ...renderMajorUpgradeFailureModesMarkdown(majorUpgradeFailureModes),
    '## 3. Transitive / Co-Consumer Compatibility Risks',
    ...(transitiveConflicts.length > 0
      ? transitiveConflicts.map((c) => `- **${c.parentArtifact}** (${c.risk}): ${c.guidance}`)
      : ['- No conflicting transitive co-consumers detected.']),
    '',
    '## 4. Supplemented Test Case Proposal (Required Before Manifest Edit — GR-007)',
    ...supplementedTestProposal.map(
      (t, idx) => `${idx + 1}. **[${t.category}]** \`${t.target}\` — ${t.description}`
    ),
    '',
    '> **Gate Policy (NEVER Static Templates — Principle #10 / P3 / GR-010v2):** Do not edit the dependency manifest until all supplemented tests are **synthesized via LLM** from `foss_test_gen` (`action: "synthesis-context"`) grounded in exact repo call-site snippets, return-value usage, CVE context, and major-upgrade failure modes, documented with structured developer rationale comments (`CVE`, `Call-Site`, `Return-Contract`, `Failure-Mode`, `Principles`, `Rationale`), pass against the current baseline, and are sealed via `foss_test_gen` (`action: "verify-and-seal"` -> `BASELINE_LOCKED`) and verified by `foss_audit` (`action: "ci-gate"`).',
    ''
  ].join('\n');

  fs.writeFileSync(markdownPath, normalizeMarkdown(md), 'utf8');

  return {
    cveId: finding.cveId,
    coverageGap,
    architecturalImpact,
    breakingChanges,
    majorUpgradeFailureModes,
    methodParamContext,
    transitiveConflicts,
    supplementedTestProposal,
    sliceSummary: {
      estimatedTokens: slice.estimatedTokens,
      callSiteCount: targetFiles.length,
      reachingEndpointCount: slice.reachingEndpoints.length
    },
    markdownPath
  };
}

/**
 * Track E (No Upstream Fix / Exhausted Rollback): Deep analysis and 5-option banking remediation plan proposal.
 */
export function generateNoFixProposal({
  repoDir,
  repoMap,
  finding,
  reachability,
  failureDiagnostics = null,
  graphContext = null,
  precomputedSlice = null,
  scanContext = null,
  precomputedArchitecturalImpact = null
}) {
  const slice =
    precomputedSlice ||
    queryDependencySlice(repoMap, {
      repoDir,
      importPrefixes: finding.importPrefixes || [],
      symbolPatterns: finding.vulnerableSymbols || [],
      maxTokens: 1500,
      scanContext
    });

  const targetFiles = Array.from(
    new Set([
      ...slice.callSites.map((s) => s.file),
      ...(reachability?.evidence || []).map((e) => e.file)
    ])
  );
  const coverageGap = getCoverageMap(repoMap, targetFiles);
  const architecturalImpact =
    precomputedArchitecturalImpact ||
    computeArchitecturalImpact({
      repoMap,
      slice,
      reachability,
      finding,
      track: TRACKS.NO_FIX_REMEDIATION_PLAN
    });

  // Golden-Source Hierarchy: Internal Nexus is the authoritative Golden Source for ApprovedReplacementLibrary;
  // Confluence/Ontology REPLACES entries are non-authoritative SOP/guidance hints verified live against Nexus!
  const goldenReplacement = graphContext?.goldenReplacement || null;
  const staleConfluenceWarning = goldenReplacement?.staleConfluenceWarning || null;
  const bankAlt = goldenReplacement ? goldenReplacement.selected : graphContext?.bankApprovedAlt || null;
  const isNexusVerified = Boolean(bankAlt?.verifiedInNexus);
  const goldenVerSuffix =
    bankAlt?.goldenVersion && bankAlt.goldenVersion !== 'runtime-stdlib' ? `@${bankAlt.goldenVersion}` : '';
  const confluenceSopNote = bankAlt?.provenance?.pageId
    ? `SOP guidance — Confluence page:${bankAlt.provenance.pageId} v${bankAlt.provenance.pageVersion || 1}`
    : null;
  const bankAltCitation = bankAlt
    ? isNexusVerified
      ? `${bankAlt.approvedPkg}${goldenVerSuffix} (${bankAlt.nexusVerificationStatus === 'STDLIB_BUILTIN' ? 'Language Runtime Stdlib' : 'Internal Nexus Golden Source'}${confluenceSopNote ? `; SOP hint: ${confluenceSopNote}` : ''})`
      : `${bankAlt.approvedPkg} (${confluenceSopNote || 'SOP Guidance Hint'} — pending live Internal Nexus verification)`
    : null;
  const alts = bankAlt
    ? [bankAltCitation, ...(finding.recommendedAlternatives || [])]
    : finding.recommendedAlternatives?.length
      ? finding.recommendedAlternatives
      : ['Standard library equivalent or Nexus-verified actively maintained library'];

  const d3fendHint = graphContext?.ontologySafety?.d3fendCountermeasure || null;
  const virtualPatchShims = generateTrackEVirtualPatchShims({
    finding,
    ecosystem: repoMap?.ecosystem || finding.ecosystem || 'unknown',
    cweId: finding.cwe || finding.iqDetail?.cwe || null
  });

  const options = [
    {
      rank: 1,
      id: 'MICRO_SEAM_REPLACEMENT',
      title: bankAlt
        ? isNexusVerified
          ? `Nexus-Verified Approved Replacement Behind Local Micro-Seam Wrapper: ${bankAlt.approvedPkg}${goldenVerSuffix} (Recommended)`
          : `SOP Replacement Hint (Verify Live in Internal Nexus): ${bankAlt.approvedPkg} (Recommended)`
        : 'Minimal-Impact Replacement Behind Local Micro-Seam Wrapper (Recommended)',
      effort: 'Low-Medium (1–3 days)',
      regressionRisk: 'Low (with characterization baseline)',
      description: bankAlt
        ? isNexusVerified
          ? `Lock existing caller behavior in ${targetFiles.join(', ') || 'affected module'} with boundary characterization tests, then replace ${finding.packageKey}:${finding.installedVersion} with **Internal Nexus-verified** replacement \`${bankAlt.approvedPkg}${goldenVerSuffix}\` inside a tiny package-local helper without refactoring surrounding MVC classes. ${bankAlt.nexusNote || bankAlt.notes}${confluenceSopNote ? ` (SOP guidance: ${confluenceSopNote}).` : '.'}`
          : `Lock existing caller behavior in ${targetFiles.join(', ') || 'affected module'} with boundary characterization tests, verify \`${bankAlt.approvedPkg}\` is available and non-quarantined in Internal Nexus (Golden Source), then swap behind a tiny package-local helper without refactoring surrounding MVC classes. SOP guidance note: ${bankAlt.notes}. Provenance: ${bankAltCitation}.`
        : `Lock existing caller behavior in ${targetFiles.join(', ') || 'affected module'} with boundary characterization tests, then replace ${finding.packageKey}:${finding.installedVersion} with ${alts[0]} inside a tiny package-local helper without refactoring surrounding MVC classes.`,
      hkmaCompliance: 'Fully eliminates EOL/unpatched component from SBOM (SPM TM-G-1 & C-RAF compliant).'
    },
    {
      rank: 2,
      id: 'INLINE_CODE_MITIGATION',
      title: d3fendHint
        ? `Inline Hardening (${d3fendHint}) & Strict Input Validation`
        : 'Inline Hardening / Strict Input Validation & Feature Disablement',
      effort: 'Low (0.5–1 day)',
      regressionRisk: 'Low',
      description: `Constrain untrusted inputs or enforce strict TLS/hostname/allow-list checks directly around the call site${d3fendHint ? ` applying MITRE D3FEND countermeasure **${d3fendHint}**` : ''}, backed by a negative security test. If proven non-exploitable, issue OpenVEX (inline_mitigations_already_exist).`,
      hkmaCompliance: 'Acceptable interim mitigation; EOL library remains in SBOM and requires follow-up removal.'
    },
    {
      rank: 3,
      id: 'COMPENSATING_RUNTIME_CONTROLS',
      title: 'Compensating Infrastructure Controls (Egress Proxy / mTLS / WAF)',
      effort: 'Low (Ops change)',
      regressionRisk: 'Minimal (0 code edits)',
      description: 'Restrict network egress to bank-internal allow-listed endpoints with mTLS / reverse-proxy TLS termination and WAF signatures.',
      hkmaCompliance: 'Requires documented compensating control record under HKMA C-RAF.'
    },
    {
      rank: 4,
      id: 'INTERNAL_OR_COMMERCIAL_BACKPORT',
      title: 'Internal Nexus/Artifactory Backport or Commercial Sealed Artifact',
      effort: 'Medium (AppSec/Platform)',
      regressionRisk: 'Very Low (binary drop-in)',
      description: 'Cherry-pick the minimal security patch onto an internal signed artifact coordinate in Nexus/Artifactory (or consume a commercial sealed backport such as Seal Security / HeroDevs) during change freezes.',
      hkmaCompliance: 'Maintains drop-in ABI parity while closing CVE during freeze windows.'
    },
    {
      rank: 5,
      id: 'TIME_BOUND_RISK_ACCEPTANCE',
      title: 'Time-Bound HKMA Risk Acceptance & Scheduled Decommission',
      effort: 'Governance only',
      regressionRisk: 'None (residual cyber risk remains)',
      description: 'Submit formal time-bound risk exception (e.g., 30–90 days) approved by CISO/Business Risk Owner with committed decommission date.',
      hkmaCompliance: 'Last resort; only permitted for non-KEV, internal-only attack surfaces.'
    }
  ];

  const outDir = evidenceDir(repoDir, finding.cveId);
  const jsonPath = path.join(outDir, 'remediation-plan.json');
  const markdownPath = path.join(outDir, 'REMEDIATION_PLAN_PROPOSAL.md');

  const planObj = {
    schemaVersion: '1.0.0',
    generatedAt: new Date().toISOString(),
    cveId: finding.cveId,
    packageKey: finding.packageKey,
    installedVersion: finding.installedVersion,
    latestOverallVersion: finding.latestOverallVersion || finding.installedVersion,
    status: 'PROPOSAL_READY',
    humanApprovalRequired: true,
    callSites: targetFiles,
    coverageGap,
    architecturalImpact,
    failureDiagnostics,
    authoritativeReplacementSource: 'INTERNAL_NEXUS_GOLDEN_SOURCE',
    goldenReplacement,
    staleConfluenceWarning,
    bankApprovedReplacement: bankAlt,
    d3fendCountermeasure: d3fendHint,
    virtualPatchShims,
    recommendedOptionId: options[0].id,
    options
  };

  fs.writeFileSync(jsonPath, JSON.stringify(planObj, null, 2) + '\n', 'utf8');

  const md = [
    `# Track E Deep Remediation Plan Proposal — ${finding.cveId}`,
    '',
    `- **Package:** \`${finding.packageKey}@${finding.installedVersion}\` (Latest published: \`${planObj.latestOverallVersion}\`, EOL: \`${Boolean(finding.eol)}\`)`,
    `- **Status:** \`PROPOSAL_READY\` (**Paused — Guardrail GR-008 blocks automated code edits until Architect / AppSec sign-off**)`,
    `- **Affected Files (${targetFiles.length}):** ${targetFiles.map((f) => `\`${f}\``).join(', ') || 'None'}`,
    `- **Structural Blast Risk Tier:** **${architecturalImpact.riskTier}** (Score: ${architecturalImpact.structuralBlastScore})`,
    `- **Existing Test Coverage on Call Sites:** **${Math.round(coverageGap.coverageRatio * 100)}%**`,
    ...(bankAlt
      ? [
          isNexusVerified
            ? `- **Nexus-Verified Replacement (Golden Source):** \`${bankAlt.approvedPkg}${goldenVerSuffix}\` — ${bankAlt.nexusNote || bankAlt.notes} (${bankAltCitation})`
            : `- **Confluence SOP Replacement Hint (Non-Authoritative — Verify in Nexus):** \`${bankAlt.approvedPkg}\` — ${bankAlt.notes} (${bankAltCitation})`
        ]
      : []),
    ...(staleConfluenceWarning
      ? [
          `- **STALE CONFLUENCE GUIDANCE REJECTED BY NEXUS:** Confluence${staleConfluenceWarning.confluencePageId ? ` (page:${staleConfluenceWarning.confluencePageId} v${staleConfluenceWarning.confluencePageVersion || 1})` : ''} suggested \`${staleConfluenceWarning.staleConfluencePkg}\`, but **Internal Nexus Golden Source** rejected it (\`${staleConfluenceWarning.nexusStatus}\`: ${staleConfluenceWarning.reason}). Please update the stale Confluence SOP page.`
        ]
      : []),
    ...(d3fendHint ? [`- **MITRE D3FEND Countermeasure:** ${d3fendHint}`] : []),
    ...(virtualPatchShims.shims.length > 0
      ? [`- **Ready-to-Deploy Interim Virtual-Patch Shims:** ${virtualPatchShims.shims.map((s) => `\`${s.kind}\``).join(', ')}`]
      : []),
    ...(failureDiagnostics ? [`- **Escalation Trigger:** ${failureDiagnostics}`] : []),
    '',
    '## Plain-English Summary (What This Means for Your Team)',
    `- **Why code edits were paused:** There is currently **no safe upgraded version** of \`${finding.packageKey}\` that fixes \`${finding.cveId}\` (or the only fix expires within 3 months). Blindly deleting or swapping it could break production, so Guardrail \`GR-008\` paused safely for human sign-off.`,
    `- **Recommended path (simplest & safest):** **${options[0].title}** — lock current behavior with a small mock-isolated test first, then swap only the **${targetFiles.length || 1}** affected call site(s) behind a tiny helper without refactoring the rest of the app.`,
    `- **What to do next:** Share this file with your Tech Lead / Architect and AppSec to pick **Option 1–5** below before writing production code.`,
    '',
    ...renderArchitecturalImpactMarkdown(architecturalImpact),
    '## Recommended Remediation Plan',
    `**Option 1 — ${options[0].title}**`,
    '',
    options[0].description,
    '',
    '> **Why Option 1 Beats Big-Bang Refactoring:** Wrapping or replacing the EOL client strictly behind its existing class boundary preserves every upstream MVC caller untouched, while a loopback wire-contract characterization test (`foss_test_gen`) locks exact protocol behavior before removal.',
    '',
    '## Evaluated Enterprise Options (5-Option Matrix)',
    ...options.map(
      (o) =>
        `### Option ${o.rank}: ${o.title}\n- **Effort:** ${o.effort} | **Regression Risk:** ${o.regressionRisk}\n- **Action:** ${o.description}\n- **HKMA Governance:** ${o.hkmaCompliance}\n`
    ),
    '## Required Human Sign-Off',
    '- [ ] Application Architect / Tech Lead approves selected Option ID',
    '- [ ] AppSec / InfoSec validates compensating controls or SBOM clearance target',
    '- [ ] Generate wire-contract & removal-proof confidence tests via `foss_test_gen` before executing Option 1/2',
    '- [ ] To authorize execution of Option 1/2 in OpenCode, record `humanApprovedPlan: true` via `foss_state`',
    ...(virtualPatchShims.shims.length > 0
      ? [
          '',
          '## Interim Virtual-Patch Compensating Control Shims (Deployable While Awaiting Option 1 Sign-Off)',
          ...virtualPatchShims.shims.flatMap((s) => [
            `### ${s.title} (\`${s.kind}\`)`,
            `- **Scope:** ${s.scope}`,
            `\`\`\`${s.language}`,
            s.snippet,
            '\`\`\`',
            ''
          ])
        ]
      : []),
    ''
  ].join('\n');

  fs.writeFileSync(markdownPath, normalizeMarkdown(md), 'utf8');

  // Always emit the bounded computational Track E Blueprint Packet (0 tokens) ready for Turn-1 architect/agent synthesis
  const blueprintPacket = buildTrackEBlueprintPacket({
    repoDir,
    repoMap,
    ecosystem: repoMap?.ecosystem || null,
    finding,
    reachability,
    bankApprovedAlt: bankAlt,
    goldenReplacement,
    ontologySafety: graphContext?.ontologySafety || null
  });

  return {
    recommendedOption: options[0],
    options,
    architecturalImpact,
    jsonPath,
    markdownPath,
    blueprintPacketPath: blueprintPacket.packetPath,
    blueprintPacket,
    plan: planObj
  };
}

const RUNTIME_FEATURE_PATTERNS = [
  { id: 'timeouts', re: /(?:set)?(?:connect|read|socket|so|connection)?timeout\b/i },
  { id: 'tls-ssl', re: /\b(?:SSLContext|TrustManager|KeyStore|verify\s*=\s*False|rejectUnauthorized|HostnameVerifier|https)\b/i },
  { id: 'redirects', re: /(?:set)?followRedirects|allow_redirects|maxRedirects|\b30[1278]\b/i },
  { id: 'auth-headers', re: /\b(?:Authorization|BasicAuth|Bearer|Credentials|setRequestHeader|headers)\b/i },
  { id: 'proxy-egress', re: /\b(?:Proxy|http_proxy|https_proxy|setProxy)\b/i },
  { id: 'connection-pooling', re: /(?:Pooling|ConnectionManager|KeepAlive|Session\(|Agent\()/i },
  { id: 'retries', re: /\b(?:retry|retries|backoff|RetryHandler)\b/i },
  { id: 'encoding-charset', re: /\b(?:UTF_8|utf-8|charset|ISO_8859|encoding)\b/i }
];

/**
 * Computational Context Packet for #5 Repo-Specific Track E Replacement Blueprints (`0` tokens):
 * Packages exact call-site code slices, detected runtime protocol features (timeouts, TLS, redirects,
 * auth, proxy, pooling), and the SQLite Ontology Confluence-certified `ApprovedReplacementLibrary`
 * so an inferential architect produces concrete before/after snippets, gotchas, and effort sizing.
 */
export function buildTrackEBlueprintPacket({
  repoDir,
  repoMap,
  ecosystem = null,
  finding,
  reachability = null,
  bankApprovedAlt = null,
  goldenReplacement = null,
  ontologySafety = null,
  maxTokens = 2000
} = {}) {
  const slice = queryDependencySlice(repoMap, {
    repoDir,
    importPrefixes: finding?.importPrefixes || [],
    symbolPatterns: finding?.vulnerableSymbols || [],
    maxTokens
  });

  const targetFiles = Array.from(
    new Set([
      ...(slice.callSites || []).map((s) => s.file),
      ...(reachability?.evidence || []).map((e) => e.file)
    ])
  ).slice(0, 4);

  let methodParamCtx = null;
  try {
    if (repoDir && fs.existsSync(repoDir)) {
      methodParamCtx = queryMethodParamContext(repoDir, {
        packageKey: finding?.packageKey || null,
        importPrefixes: finding?.importPrefixes || [],
        symbolPatterns: finding?.vulnerableSymbols || [],
        cveId: finding?.cveId || null,
        ecosystem: ecosystem || repoMap?.ecosystem || 'unknown',
        maxCallSites: 6,
        maxTokens,
        ensureBuilt: true
      });
    }
  } catch {
    methodParamCtx = null;
  }

  const callSiteCodeSlices = [];
  const detectedRuntimeFeatures = new Set();
  for (const rel of targetFiles) {
    const abs = path.join(repoDir, rel);
    if (!fs.existsSync(abs) || !fs.statSync(abs).isFile()) continue;
    const raw = fs.readFileSync(abs, 'utf8');
    for (const feat of RUNTIME_FEATURE_PATTERNS) {
      if (feat.re.test(raw)) detectedRuntimeFeatures.add(feat.id);
    }
  }
  if (methodParamCtx?.callSiteGraph?.length > 0) {
    for (const site of methodParamCtx.callSiteGraph.slice(0, 5)) {
      callSiteCodeSlices.push({
        file: normalizeRelPath(site.file),
        line: site.line,
        enclosingMethod: site.enclosingMethod?.signature || site.enclosingMethod?.fqcn || null,
        libraryCall: `${site.invocation?.libraryClass}.${site.invocation?.libraryMethod}`,
        args: site.invocation?.args || [],
        returnBinding: site.invocation?.returnBinding || null,
        returnUsage: site.invocation?.returnUsage || {},
        snippet: String(site.enclosingMethod?.body || site.invocation?.exactCallText || '').slice(0, 1800)
      });
    }
  } else if (Array.isArray(slice?.snippets) && slice.snippets.length > 0) {
    for (const sn of slice.snippets.slice(0, 4)) {
      callSiteCodeSlices.push({
        file: normalizeRelPath(sn.file),
        line: sn.startLine || 1,
        snippet: String(sn.body || '').slice(0, 1600)
      });
    }
  } else {
    for (const rel of targetFiles) {
      const abs = path.join(repoDir, rel);
      if (!fs.existsSync(abs) || !fs.statSync(abs).isFile()) continue;
      const raw = fs.readFileSync(abs, 'utf8');
      callSiteCodeSlices.push({
        file: normalizeRelPath(rel),
        totalLines: raw.split(/\r?\n/).length,
        snippet: raw.slice(0, 1400)
      });
    }
  }

  const effectiveAlt = goldenReplacement ? goldenReplacement.selected : bankApprovedAlt;
  const preferredReplacement =
    effectiveAlt?.approvedPkg ||
    finding?.recommendedAlternatives?.[0] ||
    'Standard library or Nexus-verified actively maintained equivalent';
  const nexusVerifiedPreferred = Boolean(effectiveAlt?.verifiedInNexus);
  const staleWarn = goldenReplacement?.staleConfluenceWarning || null;

  // 3-Zone Static-Prefix-First KV-Cache Layout (Wave 3 B-OPT)
  const trackEStaticPrefix = [
    `[TRACK E REPLACEMENT BLUEPRINT PACKET — STATIC PREFIX]`,
    `Role: Strategic Track E replacement architect (read-only; GR-008: do NOT mutate production code).`,
    `Authoritative Replacement Source: INTERNAL NEXUS GOLDEN SOURCE (Confluence is non-authoritative SOP guidance only).`,
    `Task: Produce a repo-specific before/after micro-seam migration sketch (citing verbatim beforeExactQuote from files below), behavioral gotchas (redirect/timeout/TLS/charset defaults), and realistic T-shirt + hours effort estimate.`
  ].join('\n');
  const compactPromptDigest = [
    trackEStaticPrefix,
    `--- SHARED CVE & GOLDEN REPLACEMENT CONTEXT ---`,
    `CVE: ${finding?.cveId || 'UNKNOWN'} | Package: ${finding?.packageKey || 'unknown'}@${finding?.installedVersion || '?'} | Ecosystem: ${ecosystem || repoMap?.ecosystem || 'unknown'}`,
    `Preferred Replacement: ${preferredReplacement}${effectiveAlt?.goldenVersion && effectiveAlt.goldenVersion !== 'runtime-stdlib' ? `@${effectiveAlt.goldenVersion}` : ''} [${nexusVerifiedPreferred ? effectiveAlt.nexusVerificationStatus : 'PENDING_NEXUS_VERIFICATION'}]`,
    ...(staleWarn ? [`STALE CONFLUENCE REJECTED BY NEXUS: Do NOT use "${staleWarn.staleConfluencePkg}" (${staleWarn.nexusStatus}).`] : []),
    ...(ontologySafety?.d3fendCountermeasure ? [`MITRE D3FEND Hardening: ${ontologySafety.d3fendCountermeasure}`] : []),
    `--- VOLATILE REPO CALL-SITE CONTEXT ---`,
    `Affected Call-Site Files: ${callSiteCodeSlices.map((c) => c.file).join(', ') || 'none'}`,
    `Detected Runtime Protocol Features: ${Array.from(detectedRuntimeFeatures).join(', ') || 'basic calls'}`
  ].join('\n');

  const packet = {
    schemaVersion: '1.1',
    generatedAt: new Date().toISOString(),
    cveId: finding?.cveId || null,
    ecosystem: ecosystem || repoMap?.ecosystem || null,
    packageKey: finding?.packageKey || null,
    installedVersion: finding?.installedVersion || null,
    authoritativeSource: 'INTERNAL_NEXUS_GOLDEN_SOURCE',
    bankApprovedAlt: effectiveAlt || null,
    goldenReplacement: goldenReplacement || null,
    staleConfluenceWarning: staleWarn,
    recommendedAlternatives: finding?.recommendedAlternatives || [],
    preferredReplacement,
    ontologySafety: ontologySafety || null,
    detectedRuntimeFeatures: Array.from(detectedRuntimeFeatures),
    callSiteCodeSlices,
    modelRouting: selectModelForTask({ component: 'track_e_blueprint', passNumber: 1 }),
    staticPrefixHash: crypto.createHash('sha256').update(trackEStaticPrefix).digest('hex').slice(0, 16),
    estimatedTokens: estimateTokensFromText(compactPromptDigest),
    compactPromptDigest
  };

  try {
    const outPath = path.join(evidenceDir(repoDir, finding.cveId), 'TRACK_E_BLUEPRINT_PACKET.json');
    atomicWriteFileSync(outPath, JSON.stringify(packet, null, 2) + '\n');
    packet.packetPath = outPath;
  } catch {
    packet.packetPath = null;
  }

  return packet;
}

/**
 * Deterministic Computational Sensor verifying a repo-specific Track E Replacement Blueprint:
 *   1. Enforces **Internal Nexus as Golden Source of Truth**: hard-blocks any proposed replacement
 *      that Nexus marked `STALE_OR_QUARANTINED_IN_NEXUS` or `MISSING_IN_NEXUS_UNVERIFIED` (even if a stale
 *      Confluence page recommended it!), and checks alignment only against Nexus-verified golden replacements.
 *   2. Enforces `GR-009` EOL safety on any pinned replacementVersion.
 *   3. Verifies EVERY `beforeAfterSnippets[].beforeExactQuote` exists verbatim in the cited repo file!
 *   4. Requires concrete `behavioralGotchas[]` and realistic `effortEstimate` (`tshirtSize` + `estimatedHours`).
 */
export function verifyTrackEBlueprint({
  repoDir,
  blueprint,
  packet = null,
  replacementNexusCheck = null,
  minEolMonths = 3,
  referenceDate = null
} = {}) {
  const violations = [];
  if (!blueprint || typeof blueprint !== 'object') {
    return { verified: false, violations: ['Blueprint must be a JSON object.'] };
  }

  const replacement = String(blueprint.recommendedReplacement || '').trim();
  if (!replacement) {
    violations.push('recommendedReplacement is required.');
  }

  // 1. Hard Nexus Golden-Source check on the proposed replacement!
  if (replacementNexusCheck) {
    if (
      replacementNexusCheck.nexusVerificationStatus === 'STALE_OR_QUARANTINED_IN_NEXUS' ||
      replacementNexusCheck.nexusVerificationStatus === 'MISSING_IN_NEXUS_UNVERIFIED'
    ) {
      violations.push(
        `Internal Nexus Golden-Source rejection: proposed replacement "${replacement}" failed Nexus verification (${replacementNexusCheck.nexusVerificationStatus}: ${replacementNexusCheck.note}).`
      );
    }
  } else if (packet?.staleConfluenceWarning?.staleConfluencePkg) {
    const stalePkg = String(packet.staleConfluenceWarning.staleConfluencePkg).toLowerCase();
    const staleShort = stalePkg.split('/').pop().split(':').pop();
    if (replacement.toLowerCase().includes(stalePkg) || (staleShort && replacement.toLowerCase() === staleShort)) {
      violations.push(
        `Internal Nexus Golden-Source rejection: "${replacement}" matches stale Confluence hint rejected by Nexus (${packet.staleConfluenceWarning.nexusStatus}).`
      );
    }
  }

  // 2. Require deviationJustification ONLY when a Nexus-verified (or stdlib) preferred replacement exists!
  // Never force a blueprint to match an unverified/stale Confluence SOP hint.
  const preferredAlt = packet?.bankApprovedAlt || null;
  if (preferredAlt?.approvedPkg && preferredAlt.verifiedInNexus === true) {
    const goldenPkg = String(preferredAlt.approvedPkg).toLowerCase();
    if (!replacement.toLowerCase().includes(goldenPkg) && !blueprint.deviationJustification) {
      violations.push(
        `Nexus-verified replacement mismatch: Internal Nexus Golden Source verified "${preferredAlt.approvedPkg}", but blueprint proposed "${replacement}" without explicit deviationJustification.`
      );
    }
  }

  if (blueprint.replacementVersion) {
    const eol = evaluateEolHorizon(replacement, blueprint.replacementVersion, { referenceDate, minEolMonths });
    if (!eol.safe) {
      violations.push(
        `GR-009: Proposed replacement ${replacement}@${blueprint.replacementVersion} is imminent-EOL (${eol.eolDate}).`
      );
    }
  }

  const snippets = Array.isArray(blueprint.beforeAfterSnippets) ? blueprint.beforeAfterSnippets : [];
  if (snippets.length === 0) {
    violations.push('Blueprint must include >= 1 concrete beforeAfterSnippets entry grounded in repository code.');
  }
  const verifiedSnippets = [];
  for (const s of snippets) {
    const check = verifyExactCodeQuoteInRepo(repoDir, s?.file, s?.beforeExactQuote);
    if (!check.valid) {
      violations.push(`beforeAfterSnippets check failed: ${check.reason}`);
    } else if (!String(s?.afterCode || '').trim()) {
      violations.push(`beforeAfterSnippets for ${check.file} is missing afterCode.`);
    } else {
      verifiedSnippets.push({
        file: check.file,
        beforeExactQuote: s.beforeExactQuote,
        afterCode: s.afterCode,
        explanation: s.explanation || ''
      });
    }
  }

  const gotchas = Array.isArray(blueprint.behavioralGotchas)
    ? blueprint.behavioralGotchas.filter((g) => String(g || '').trim().length >= 10)
    : [];
  if (gotchas.length === 0) {
    violations.push('Blueprint must list >= 1 concrete behavioralGotcha (e.g., redirect, timeout, TLS, or exception delta).');
  }

  const effort = blueprint.effortEstimate || {};
  const validSizes = new Set(['XS', 'S', 'M', 'L', 'XL']);
  if (!validSizes.has(String(effort.tshirtSize || '').toUpperCase()) || !(Number(effort.estimatedHours) > 0)) {
    violations.push('effortEstimate must include valid tshirtSize (XS|S|M|L|XL) and positive estimatedHours.');
  }

  return {
    verified: violations.length === 0,
    recommendedReplacement: replacement,
    replacementVersion: blueprint.replacementVersion || null,
    verifiedSnippets,
    behavioralGotchas: gotchas,
    effortEstimate: {
      tshirtSize: String(effort.tshirtSize || '').toUpperCase() || null,
      estimatedHours: Number(effort.estimatedHours) || null,
      rationale: effort.rationale || ''
    },
    migrationChecklist: Array.isArray(blueprint.migrationChecklist) ? blueprint.migrationChecklist : [],
    violations
  };
}

/**
 * Executes #5 Repo-Specific Track E Replacement Blueprint Synthesis:
 *   - Builds `TRACK_E_BLUEPRINT_PACKET.json` deterministically (`0` tokens).
 *   - When `reasonerCallback` is provided, synthesizes a bespoke migration blueprint, verifies every
 *     verbatim before-snippet + bank-certified replacement alignment + gotchas + effort estimate,
 *     and writes `TRACK_E_MIGRATION_BLUEPRINT.json` & `TRACK_E_MIGRATION_BLUEPRINT.md` (still paused under GR-008!).
 */
export async function synthesizeTrackEReplacementBlueprint({
  repoDir,
  repoMap,
  ecosystem = null,
  finding,
  reachability = null,
  bankApprovedAlt = null,
  goldenReplacement = null,
  ontologySafety = null,
  reasonerCallback = null,
  nexusUrl = null,
  nexusUrls = null,
  nexusVersionMap = {},
  nexusFetchImpl = undefined,
  strictNexusCatalog = false,
  offline = false,
  minEolMonths = 3,
  referenceDate = null
} = {}) {
  const resolvedGolden =
    goldenReplacement ||
    (await resolveGoldenApprovedReplacement({
      confluenceHint: bankApprovedAlt,
      candidateAlternatives: finding?.recommendedAlternatives || [],
      ecosystem: ecosystem || repoMap?.ecosystem || null,
      nexusUrl,
      nexusUrls,
      nexusVersionMap,
      nexusFetchImpl,
      strictNexusCatalog,
      minEolMonths,
      referenceDate,
      offline
    }));

  const packet = buildTrackEBlueprintPacket({
    repoDir,
    repoMap,
    ecosystem,
    finding,
    reachability,
    bankApprovedAlt: resolvedGolden.selected,
    goldenReplacement: resolvedGolden,
    ontologySafety
  });

  if (typeof reasonerCallback !== 'function') {
    return {
      synthesized: false,
      needsAgentPickup: true,
      verified: false,
      packetPath: packet.packetPath,
      compactPromptDigest: packet.compactPromptDigest,
      goldenReplacement: resolvedGolden,
      packet
    };
  }

  const rawBlueprint = await reasonerCallback(packet);
  const replacementNexusCheck = rawBlueprint?.recommendedReplacement
    ? await verifyReplacementLibraryAgainstNexus({
        replacement: rawBlueprint.replacementVersion
          ? `${rawBlueprint.recommendedReplacement}@${rawBlueprint.replacementVersion}`
          : rawBlueprint.recommendedReplacement,
        ecosystem: ecosystem || repoMap?.ecosystem || null,
        nexusUrl,
        nexusUrls,
        nexusVersionMap,
        nexusFetchImpl,
        strictNexusCatalog,
        minEolMonths,
        referenceDate,
        offline
      })
    : null;

  const verifiedRes = verifyTrackEBlueprint({
    repoDir,
    blueprint: rawBlueprint,
    packet,
    replacementNexusCheck,
    minEolMonths,
    referenceDate
  });

  const outDir = evidenceDir(repoDir, finding.cveId);
  const jsonPath = path.join(outDir, 'TRACK_E_MIGRATION_BLUEPRINT.json');
  const mdPath = path.join(outDir, 'TRACK_E_MIGRATION_BLUEPRINT.md');

  const savedObj = {
    schemaVersion: '1.0',
    generatedAt: new Date().toISOString(),
    cveId: finding.cveId,
    packageKey: finding.packageKey,
    status: 'PROPOSAL_READY_PAUSED_GR008',
    ...verifiedRes,
    packetPath: packet.packetPath
  };
  atomicWriteFileSync(jsonPath, JSON.stringify(savedObj, null, 2) + '\n');

  const md = [
    `# Track E Repo-Specific Replacement Blueprint — ${finding.cveId}`,
    '',
    `- **Retiring Package:** \`${finding.packageKey}@${finding.installedVersion}\``,
    `- **Recommended Replacement:** \`${verifiedRes.recommendedReplacement}\`${verifiedRes.replacementVersion ? ` (\`${verifiedRes.replacementVersion}\`)` : ''}`,
    `- **Effort Estimate:** **${verifiedRes.effortEstimate.tshirtSize || '?'}** (~${verifiedRes.effortEstimate.estimatedHours || '?'} hours)${verifiedRes.effortEstimate.rationale ? ` — ${verifiedRes.effortEstimate.rationale}` : ''}`,
    `- **Provenance Verified:** \`${verifiedRes.verified}\` | **Execution Status:** \`PAUSED (GR-008 Human Sign-Off Required)\``,
    '',
    '## Side-by-Side Before / After Micro-Seam Sketch',
    ...verifiedRes.verifiedSnippets.flatMap((s, idx) => [
      `### ${idx + 1}. \`${s.file}\``,
      ...(s.explanation ? [s.explanation, ''] : []),
      '**Before (Verbatim from Repository):**',
      '```',
      s.beforeExactQuote,
      '```',
      '**After (Proposed Micro-Seam Replacement):**',
      '```',
      s.afterCode,
      '```',
      ''
    ]),
    '## Behavioral Gotchas & Runtime Semantics to Watch',
    ...verifiedRes.behavioralGotchas.map((g) => `- ${g}`),
    '',
    ...(verifiedRes.migrationChecklist.length > 0
      ? ['## Concrete Migration Checklist', ...verifiedRes.migrationChecklist.map((c) => `- [ ] ${c}`), '']
      : []),
    ...(verifiedRes.violations.length > 0
      ? ['## Blueprint Verification Rejections', ...verifiedRes.violations.map((v) => `- ${v}`), '']
      : [])
  ].join('\n');
  atomicWriteFileSync(mdPath, normalizeMarkdown(md));

  return {
    synthesized: true,
    ...savedObj,
    jsonPath,
    mdPath,
    packet
  };
}

/**
 * Generates concrete, immediately deployable interim Virtual-Patch Compensating Control Shims
 * for Track E (`NO_FIX_REMEDIATION_PLAN`) vulnerabilities so teams can shrink exposure while
 * awaiting GR-008 Architect / AppSec sign-off on Option 1 library replacement (v6.0-C).
 */
export function generateTrackEVirtualPatchShims({
  finding = {},
  ecosystem = 'unknown',
  cweId = null
} = {}) {
  const eco = String(ecosystem || finding?.ecosystem || 'unknown').toLowerCase();
  const cveId = String(finding?.cveId || finding?.findingId || 'UNKNOWN-CVE').toUpperCase();
  const pkg = String(finding?.packageKey || 'affected-package');
  const rawCwe = String(cweId || finding?.cwe || finding?.iqDetail?.cwe || '').toUpperCase();
  const cweMatch = rawCwe.match(/CWE-(\d+)/);
  const normCwe = cweMatch ? `CWE-${cweMatch[1]}` : null;
  const blob = `${cveId} ${pkg} ${normCwe || ''} ${finding?.title || ''} ${finding?.remediationNotes || ''}`;
  const isDeser = normCwe === 'CWE-502' || /deserializ|ObjectInputStream|InvokerTransformer|snakeyaml/i.test(blob);
  const isXxe = normCwe === 'CWE-611' || /xxe|xml external entity|doctype/i.test(blob);
  const isPathTraversal = normCwe === 'CWE-22' || /path traversal|\.\.\//i.test(blob);
  const isProtoPollution = normCwe === 'CWE-1321' || /prototype pollution|__proto__/i.test(blob);

  const shims = [];

  if (eco.startsWith('java') || eco === 'unknown') {
    if (isDeser) {
      shims.push({
        kind: 'JVM_JEP290_SERIAL_FILTER',
        title: 'JVM JEP-290 Deserialization Filter (Deny-All Default)',
        language: 'bash',
        scope: `JVM startup option mitigating ${cveId} (${normCwe || 'CWE-502'}) in ${pkg} without code edits`,
        snippet: `JAVA_TOOL_OPTIONS="\${JAVA_TOOL_OPTIONS} -Djdk.serialFilter=maxdepth=5;maxrefs=50;maxbytes=65536;java.base/*;!*"`
      });
    }
    if (isXxe) {
      shims.push({
        kind: 'JAVA_XXE_PARSER_HARDENING',
        title: 'JAXP DocumentBuilderFactory XXE Hardening Shim',
        language: 'java',
        scope: `Disable external entities / DOCTYPE declarations around ${pkg} (${cveId})`,
        snippet: [
          `// Interim Virtual Patch for ${cveId} (${pkg})`,
          `DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();`,
          `dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);`,
          `dbf.setFeature("http://xml.org/sax/features/external-general-entities", false);`,
          `dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);`,
          `dbf.setXIncludeAware(false);`,
          `dbf.setExpandEntityReferences(false);`
        ].join('\n')
      });
    }
    shims.push({
      kind: 'SPRING_ONCE_PER_REQUEST_FILTER',
      title: 'Spring OncePerRequestFilter Input Guard Shim',
      language: 'java',
      scope: `Interim servlet-layer virtual patch blocking exploit payloads for ${cveId} (${pkg})`,
      snippet: [
        `// Interim Virtual Patch Filter for ${cveId} (${pkg}) — remove once Option 1 library swap completes`,
        `@Component`,
        `public class ${cveId.replace(/[^A-Za-z0-9]/g, '')}VirtualPatchFilter extends OncePerRequestFilter {`,
        `  private static final Pattern BLOCKED = Pattern.compile(${isPathTraversal ? '"(\\\\.\\\\./|%2e%2e|%252e)"' : isDeser ? '"(rO0AB|!!javax\\\\.|!!java\\\\.lang\\\\.ProcessBuilder)"' : '"(\\\\$\{jndi:|\\\\$\\\\{script:|__proto__|<!DOCTYPE)"'}, Pattern.CASE_INSENSITIVE);`,
        `  @Override`,
        `  protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain) throws IOException, ServletException {`,
        `    String uri = String.valueOf(req.getRequestURI()) + "?" + String.valueOf(req.getQueryString());`,
        `    if (BLOCKED.matcher(uri).find()) { res.sendError(HttpServletResponse.SC_BAD_REQUEST, "Blocked by interim virtual patch (${cveId})"); return; }`,
        `    chain.doFilter(req, res);`,
        `  }`,
        `}`
      ].join('\n')
    });
  }

  if (eco.startsWith('node')) {
    shims.push({
      kind: 'EXPRESS_VIRTUAL_PATCH_MIDDLEWARE',
      title: 'Express Interim Request Guard Middleware',
      language: 'javascript',
      scope: `Interim HTTP middleware mitigating ${cveId} (${pkg}) before route dispatch`,
      snippet: [
        `// Interim Virtual Patch Middleware for ${cveId} (${pkg})`,
        `export function virtualPatchGuard(req, res, next) {`,
        `  const serialized = JSON.stringify({ url: req.originalUrl, body: req.body || null });`,
        `  const blockedRe = ${isProtoPollution ? '/"(__proto__|constructor|prototype)"/i' : isPathTraversal ? '/(\\.\\.\\/|%2e%2e)/i' : '/(__proto__|constructor\\.prototype|\\.\\.\\/)/i'};`,
        `  if (blockedRe.test(serialized)) return res.status(400).json({ error: 'Blocked by interim virtual patch (${cveId})' });`,
        `  return next();`,
        `}`
      ].join('\n')
    });
  }

  if (eco.startsWith('python')) {
    shims.push({
      kind: 'FLASK_BEFORE_REQUEST_GUARD',
      title: 'Flask/WSGI before_request Virtual Patch Shim',
      language: 'python',
      scope: `Interim WSGI request sanitizer mitigating ${cveId} (${pkg})`,
      snippet: [
        `# Interim Virtual Patch Hook for ${cveId} (${pkg})`,
        `import re`,
        `from flask import abort, request`,
        `_BLOCKED_RE = re.compile(r"${isDeser ? '!!python/|__reduce__' : isPathTraversal ? '\\.\\./|%2e%2e' : '\\{\\{.*__class__|!!python/|\\.\\./'}", re.IGNORECASE)`,
        `def enforce_virtual_patch_${cveId.replace(/[^A-Za-z0-9]/g, '_').toLowerCase()}():`,
        `    raw = f"{request.full_path} {request.get_data(as_text=True)[:4096]}"`,
        `    if _BLOCKED_RE.search(raw):`,
        `        abort(400, description="Blocked by interim virtual patch (${cveId})")`
      ].join('\n')
    });
  }

  // Universal ModSecurity / OWASP CRS WAF virtual patch rule (applicable across all ecosystems!)
  const ruleNumericId = 990000 + (Math.abs(cveId.split('').reduce((acc, ch) => acc * 31 + ch.charCodeAt(0), 7)) % 9000);
  const wafPattern = isDeser
    ? '(?:rO0AB|!!javax\\.|!!java\\.lang\\.ProcessBuilder|!!python/)'
    : isXxe
      ? '(?:<!DOCTYPE|<!ENTITY)'
      : isPathTraversal
        ? '(?:\\.\\./|%2e%2e)'
        : '(?:\\$\\{(?:jndi|script):|__proto__|<!ENTITY)';

  shims.push({
    kind: 'MODSECURITY_WAF_SECRULE',
    title: 'Edge WAF / ModSecurity Virtual-Patch SecRule',
    language: 'apacheconf',
    scope: `Zero-code-edit perimeter virtual patch for ${cveId} (${pkg})`,
    snippet: `SecRule REQUEST_URI|ARGS|REQUEST_BODY "@rx ${wafPattern}" "id:${ruleNumericId},phase:2,deny,status:403,log,msg:'Virtual Patch for ${cveId} (${pkg})'"`
  });

  return {
    cveId,
    packageKey: pkg,
    ecosystem: eco,
    cwe: normCwe,
    shims
  };
}

/**
 * Builds the comprehensive Tier-2 Track D Rich LLM Analysis / Triage / Remediation / Build / Test
 * Context Packet (v7.0) unifying all 5 context pillars:
 *   1. Original repo call-site line-level surrounding code (+/-12 lines with >>> marker) + method/param/return usage
 *   2. Full CVE report context (CVSS, KEV, EPSS, CWE, IQ threat/policy, vulnerable symbols)
 *   3. All library-specific major-upgrade failure modes + retired/changed method migration recipes
 *   4. Repo-specific Confluence architecture & Agent.md SDLC constraints
 *   5. Industry SOTA testing design principles (P1-P12) & 6-tag structured developer comment contract
 */
export function buildTrackDRemediationPacket({
  repoDir,
  finding,
  repoMap = null,
  slice = null,
  reachability = null,
  sdlcContext = null,
  abiDiff = null,
  buildErrorOutput = '',
  testSynthesisContext = null,
  graphContext = null,
  passNumber = 1,
  priorAttemptsFailed = 0,
  priorPolicyFenceRejected = false
} = {}) {
  const eco = repoMap?.ecosystem || finding?.ecosystem || 'unknown';
  const callSites = testSynthesisContext?.callSiteCodeSlices || [];
  const failureModes = testSynthesisContext?.majorUpgradeFailureModes?.failureModes || [];
  const retiredMethods = testSynthesisContext?.retiredMethodImpacts?.impacts || [];
  const confluenceArch = testSynthesisContext?.confluenceArchitectureContext || (sdlcContext
    ? {
        agentFiles: (sdlcContext.agentFiles || []).map((f) => f.path || f),
        confluencePages: (sdlcContext.confluencePages || []).map((p) => ({
          title: p.title || 'Confluence Architecture Page',
          url: p.url || null,
          excerpt: String(p.excerpt || p.summary || p.fullText || '').slice(0, 600)
        })),
        sdlcDirectives: (sdlcContext.sdlcDirectives || []).slice(0, 10)
      }
    : null);

  const staticPrefix = [
    '[TRACK D MAJOR UPGRADE REMEDIATION & TEST PACKET — STATIC PREFIX]',
    'Role: Context-Specific Major-Upgrade Remediator & SOTA Test Architect.',
    'Objective: Analyze -> Triage -> Remediate (adapting retired/removed library methods and changed behaviors!) -> Build -> Test.',
    'Mandatory Constraints:',
    '  1. Preserve 100% behavioral parity on all downstream return-value consumers & caller contracts.',
    '  2. Whenever the new major library retires or changes a method signature, generate the minimal surgical adapter/call-site fix strictly within GR-005 diff budgets (<= 5 files, <= 150 net lines).',
    '  3. Author repo-specific SOTA tests (P1-P12, ZERO static templates, GR-010v2) with 6-tag structured developer comments (`CVE:`, `Call-Site:`, `Return-Contract:`, `Failure-Mode:`, `Principles:`, `Rationale:`).',
    '  4. Respect every repo-specific Confluence architecture invariant & SDLC directive below.',
    '  5. Run real native build + tests (STOP-003); NEVER skip tests or mock the upgraded library.'
  ].join('\n');

  const sharedContext = [
    '--- CVE & MAJOR UPGRADE FAILURE-MODE CONTEXT ---',
    `CVE: ${finding?.cveId || 'UNKNOWN'} | Ecosystem: ${eco} | Package: ${finding?.packageKey}@${finding?.installedVersion || '?'} -> ${finding?.targetVersion || '?'}`,
    `Severity: ${finding?.severity || 'UNKNOWN'}${finding?.cvss != null ? ` (CVSS ${finding.cvss})` : ''}${finding?.kev ? ' [CISA KEV]' : ''}${finding?.cwe ? ` | ${finding.cwe}` : ''}`,
    `All Identified Major-Upgrade Failure Modes (${failureModes.length}):`,
    ...(failureModes.length > 0
      ? failureModes.map((fm) => `  - [${fm.code} | ${fm.severity}] ${fm.concreteFailureMechanism}`)
      : ['  - Inspect ABI changes, default behavior shifts, exception hierarchies, and serialization parity.']),
    `Retired / Signature-Changed Methods Requiring Code Fixes (${retiredMethods.length}):`,
    ...(retiredMethods.length > 0
      ? retiredMethods.map((rm) => `  - [${rm.changeKind}] ${rm.symbol} -> Fix: ${rm.concreteFixStrategy}`)
      : ['  - None detected statically; verify via live compiler/test output.'])
  ].join('\n');

  const volatileRepoContext = [
    '--- REPO CALL-SITE SURROUNDING CODE & CONFLUENCE ARCHITECTURE ---',
    ...(confluenceArch?.confluencePages?.length
      ? [
          'Confluence Repo Architecture Context:',
          ...confluenceArch.confluencePages.slice(0, 4).map((p) => `  - ${p.title} (${p.url || 'internal'}): ${p.excerpt || 'see page'}`)
        ]
      : []),
    ...(confluenceArch?.sdlcDirectives?.length
      ? ['Repo SDLC / Architecture Invariants:', ...confluenceArch.sdlcDirectives.slice(0, 6).map((d) => `  - ${d}`)]
      : []),
    `Original Repo Call Sites with Surrounding Lines (${callSites.length}):`,
    ...callSites.slice(0, 5).flatMap((cs, i) => [
      `  Call Site #${i + 1}: ${cs.file}:${cs.line} (${cs.enclosingMethod || 'method'}) -> ${cs.libraryCall || cs.exactCallText || ''}`,
      ...(cs.surroundingCodeWithLines ? [cs.surroundingCodeWithLines] : cs.snippet ? [cs.snippet.slice(0, 1200)] : [])
    ]),
    ...(buildErrorOutput ? [`Latest Build / Compiler Failure Output:\n${String(buildErrorOutput).slice(-2500)}`] : [])
  ].join('\n');

  const compactPromptDigest = [staticPrefix, sharedContext, volatileRepoContext].join('\n\n');
  const modelRouting = selectModelForTask({
    component: 'surgical_implement',
    passNumber,
    priorAttemptsFailed,
    priorPolicyFenceRejected,
    isNovelBomConflict: Boolean(retiredMethods.length >= 2 && buildErrorOutput)
  });

  return {
    schemaVersion: '1.1.0',
    track: 'MAJOR_UPGRADE_DEEP_DIVE',
    cveId: finding?.cveId || null,
    packageKey: finding?.packageKey || null,
    installedVersion: finding?.installedVersion || null,
    targetVersion: finding?.targetVersion || null,
    ecosystem: eco,
    callSites,
    failureModes,
    retiredMethods,
    confluenceArchitectureContext: confluenceArch,
    abiDiffSummary: abiDiff
      ? {
          totalBreaking: abiDiff.totalUpstreamBreakingChanges ?? (abiDiff.breakingChanges || []).length,
          impactedCount: (abiDiff.impactedCallSites || []).length,
          zeroBreakingImpactProven: Boolean(abiDiff.zeroBreakingImpactProven)
        }
      : null,
    graphIntelligence: graphContext || null,
    modelRouting,
    staticPrefixHash: crypto.createHash('sha256').update(staticPrefix).digest('hex').slice(0, 16),
    estimatedTokens: estimateTokensFromText(compactPromptDigest),
    compactPromptDigest
  };
}
