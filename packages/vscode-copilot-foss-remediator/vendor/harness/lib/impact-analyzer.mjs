import fs from 'node:fs';
import path from 'node:path';
import { getCoverageMap, queryDependencySlice } from './repo-map.mjs';
import { TRACKS, getStateDir } from './state-machine.mjs';
import {
  computeArchitecturalImpact,
  renderArchitecturalImpactMarkdown
} from './architectural-narrative.mjs';
import { normalizeMarkdown } from './markdown-lint.mjs';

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
  apiDiffReport = null
}) {
  const slice = queryDependencySlice(repoMap, {
    repoDir,
    importPrefixes: finding.importPrefixes || [],
    symbolPatterns: finding.vulnerableSymbols || [],
    maxTokens: 1500
  });

  const targetFiles = Array.from(
    new Set([
      ...slice.callSites.map((s) => s.file),
      ...(reachability?.evidence || []).map((e) => e.file)
    ])
  );

  const coverageGap = getCoverageMap(repoMap, targetFiles);
  const architecturalImpact = computeArchitecturalImpact({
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
    '> **Gate Policy:** Do not edit the dependency manifest until all supplemented tests pass against the current baseline and are sealed (`BASELINE_LOCKED`). Run `foss_test_gen` (`action: "plan"` / `"scaffold"` / `"confidence"`) to generate the principle-backed confidence suite.',
    ''
  ].join('\n');

  fs.writeFileSync(markdownPath, normalizeMarkdown(md), 'utf8');

  return {
    cveId: finding.cveId,
    coverageGap,
    architecturalImpact,
    breakingChanges,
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
  graphContext = null
}) {
  const slice = queryDependencySlice(repoMap, {
    repoDir,
    importPrefixes: finding.importPrefixes || [],
    symbolPatterns: finding.vulnerableSymbols || [],
    maxTokens: 1500
  });

  const targetFiles = Array.from(
    new Set([
      ...slice.callSites.map((s) => s.file),
      ...(reachability?.evidence || []).map((e) => e.file)
    ])
  );
  const coverageGap = getCoverageMap(repoMap, targetFiles);
  const architecturalImpact = computeArchitecturalImpact({
    repoMap,
    slice,
    reachability,
    finding,
    track: TRACKS.NO_FIX_REMEDIATION_PLAN
  });

  // Closed-Loop Graph Opportunity #1: inject Confluence-certified bank replacement (`REPLACES` edge) directly into Option 1!
  const bankAlt = graphContext?.bankApprovedAlt || null;
  const bankAltCitation = bankAlt
    ? `${bankAlt.approvedPkg}${bankAlt.provenance?.pageId ? ` (Confluence page:${bankAlt.provenance.pageId} v${bankAlt.provenance.pageVersion || 1})` : ' (Certified Bank Ontology)'}`
    : null;
  const alts = bankAlt
    ? [bankAltCitation, ...(finding.recommendedAlternatives || [])]
    : finding.recommendedAlternatives?.length
      ? finding.recommendedAlternatives
      : ['Standard library equivalent or bank-approved actively maintained library'];

  const d3fendHint = graphContext?.ontologySafety?.d3fendCountermeasure || null;

  const options = [
    {
      rank: 1,
      id: 'MICRO_SEAM_REPLACEMENT',
      title: bankAlt
        ? `Bank-Certified Replacement Behind Local Micro-Seam Wrapper: ${bankAlt.approvedPkg} (Recommended)`
        : 'Minimal-Impact Replacement Behind Local Micro-Seam Wrapper (Recommended)',
      effort: 'Low-Medium (1–3 days)',
      regressionRisk: 'Low (with characterization baseline)',
      description: bankAlt
        ? `Lock existing caller behavior in ${targetFiles.join(', ') || 'affected module'} with boundary characterization tests, then replace ${finding.packageKey}:${finding.installedVersion} with bank-certified standard \`${bankAlt.approvedPkg}\` inside a tiny package-local helper without refactoring surrounding MVC classes. Standard note: ${bankAlt.notes}. Provenance: ${bankAltCitation}.`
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
    bankApprovedReplacement: bankAlt,
    d3fendCountermeasure: d3fendHint,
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
    ...(bankAlt ? [`- **Bank-Certified Replacement (SQLite Ontology \`REPLACES\`):** \`${bankAlt.approvedPkg}\` — ${bankAlt.notes} (${bankAltCitation})`] : []),
    ...(d3fendHint ? [`- **MITRE D3FEND Countermeasure:** ${d3fendHint}`] : []),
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
    ''
  ].join('\n');

  fs.writeFileSync(markdownPath, normalizeMarkdown(md), 'utf8');

  return {
    recommendedOption: options[0],
    options,
    architecturalImpact,
    jsonPath,
    markdownPath,
    plan: planObj
  };
}
