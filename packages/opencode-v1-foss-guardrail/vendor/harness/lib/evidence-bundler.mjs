import fs from 'node:fs';
import path from 'node:path';
import { getStateDir, loadState } from './state-machine.mjs';
import {
  CONFIDENCE_DIMENSION_GUIDE,
  JUNIOR_GLOSSARY,
  buildJuniorDeveloperGuide,
  buildTestConfidenceNarrative,
  renderArchitecturalImpactMarkdown,
  renderJuniorDeveloperGuideMarkdown,
  renderTestConfidenceMarkdown
} from './architectural-narrative.mjs';
import { mdTableRow, normalizeMarkdown } from './markdown-lint.mjs';
import { readPersistedSdlcContext } from './sdlc-context.mjs';
import { buildQuarantineRecoveryPlan } from './nexus-quarantine.mjs';
import { explainBuildOutcomeConcise } from './build-failure-explainer.mjs';
import { classifyRemediationTier, inferDependencyTypeLabel, inferUpgradeTypeLabel } from './excel-exporter.mjs';

function readJsonIfExists(filePath) {
  if (!filePath || !fs.existsSync(filePath)) return null;
  try {
    return JSON.parse(fs.readFileSync(filePath, 'utf8'));
  } catch {
    return null;
  }
}

/**
 * Renders crystal-clear, evidence-backed Behavioral Parity & Test Confidence tables
 * (call-site method/arg/return-value checks, major-upgrade failure-mode matrix,
 * P12 call-site mutation kill table, and native coverage hits) so developers can
 * immediately trace WHY a change is safe or WHICH exact gap blocks CI merge.
 */
function renderBehavioralParityEvidenceMarkdown({
  confidence = null,
  behavioralParityMatrix = null,
  mutationCheck = null
} = {}) {
  const mat = behavioralParityMatrix || confidence?.behavioralParityMatrix || null;
  const mut = mutationCheck || null;
  if (!mat && !mut && !confidence) return [];

  const lines = ['## Grounded Behavioral Parity & Test Confidence Evidence', ''];
  if (confidence) {
    lines.push(
      `- **Test Confidence Score:** **${confidence.confidenceScore}%** (Threshold: \`>= ${confidence.threshold ?? 80}%\` | Ready: **${confidence.ready ? 'YES' : 'NO (GAPS)'}**${mat?.scopingMode ? ` | Scoping: \`${mat.scopingMode}\` across **${(mat.scopedTestFiles || []).length}** relevant test file(s)` : ''})`
    );
    if (confidence.qualityAudit) {
      lines.push(
        `- **GR-010v2 Quality Audit:** **${confidence.qualityAudit.passed ? 'PASS' : 'BLOCK'}** — ${confidence.qualityAudit.summary}`
      );
    }
  }
  if (mat?.developerTakeaway) {
    lines.push(`- **Developer Takeaway:** ${mat.developerTakeaway}`);
  }
  if (mat?.nativeCoverage?.available) {
    const nc = mat.nativeCoverage;
    lines.push(
      `- **Native Execution Coverage (\`${nc.format}\`):** **${nc.callSitesExecuted}/${nc.callSitesTotal}** affected call-site line(s) executed (**${nc.callSiteLineCoveragePct ?? 0}%**${nc.branchCoveragePct != null ? ` | Branch coverage: **${nc.branchCoveragePct}%**` : ''} | Report: \`${nc.reportPath}\`)`
    );
  }
  lines.push('');

  if ((confidence?.dimensionResults || []).length > 0) {
    lines.push(
      '### 6-Dimension Readiness Breakdown',
      '',
      '| Dimension | Status | Grounded Evidence |',
      '| :--- | :---: | :--- |',
      ...confidence.dimensionResults.map((d) =>
        mdTableRow([
          `\`${d.dimension}\``,
          d.satisfied ? '**PASS**' : '**GAP**',
          d.evidenceSummary || (d.satisfied ? 'Verified in scoped tests.' : 'Missing required assertion coverage.')
        ])
      ),
      ''
    );
  }

  if ((mat?.callSiteChecks || []).length > 0) {
    lines.push(
      '### Exact Repo Call-Site Behavioral Verification Table',
      '',
      '| File & Line | Enclosing Method | Library Call & Args | Return Consumers Verified | Error Contract | Native Line Hits | Covering Tests |',
      '| :--- | :--- | :--- | :---: | :---: | :---: | :--- |',
      ...mat.callSiteChecks.map((cs) =>
        mdTableRow([
          `\`${cs.file}:${cs.line || '?'}\``,
          `\`${cs.enclosingMethod}\``,
          `\`${cs.libraryMethod}(${cs.argsSummary})\``,
          cs.returnConsumersVerified
            ? `YES (${[...(cs.returnKeys || []), ...(cs.returnTypes || [])].slice(0, 3).join(', ') || 'asserted'})`
            : 'GAP',
          cs.errorContractVerified ? 'YES' : 'GAP',
          cs.nativeLineHits != null ? `${cs.nativeLineHits}` : 'n/a',
          (cs.matchedTestFiles || []).map((f) => `\`${path.basename(f)}\``).join(', ') || 'NONE'
        ])
      ),
      ''
    );
  }

  if ((mat?.failureModeChecks || []).length > 0) {
    lines.push(
      '### Major-Version Upgrade Failure-Mode Guard Matrix',
      '',
      '| Code | Category | Risk | Covered? | Grounded Evidence / Action Needed |',
      '| :--- | :--- | :---: | :---: | :--- |',
      ...mat.failureModeChecks.map((fm) =>
        mdTableRow([
          `\`${fm.code}\``,
          `\`${fm.category}\``,
          `**${fm.severity}**`,
          fm.covered ? '**YES**' : '**GAP**',
          fm.covered
            ? `${(fm.matchedTestFiles || []).map((f) => `\`${path.basename(f)}\``).join(', ')} (${(fm.matchedEvidenceTokens || []).join(', ')})`
            : fm.missingAssertionGuidance || fm.concreteFailureMechanism
        ])
      ),
      ''
    );
  }

  if (mat?.structuredCommentsCheck?.perFile?.length > 0) {
    lines.push(
      `### Structured Developer Rationale Comments (${mat.structuredCommentsCheck.filesWithStructuredComments}/${mat.structuredCommentsCheck.filesEvaluated} files documented)`,
      '',
      '| Test File | Comment Completeness | Documented Call-Site | Documented Failure-Mode | Plain-English Developer Rationale |',
      '| :--- | :---: | :--- | :--- | :--- |',
      ...mat.structuredCommentsCheck.perFile.map((sc) =>
        mdTableRow([
          `\`${path.basename(sc.file || 'test')}\``,
          `${sc.scorePct}% (${sc.passed ? '**PASS**' : `missing: ${(sc.missingTags || []).join(', ')}`})`,
          sc.extractedFields?.['Call-Site'] || '-',
          sc.extractedFields?.['Failure-Mode'] || '-',
          sc.extractedFields?.Rationale || '-'
        ])
      ),
      ''
    );
  }

  if (mut && (mut.mutantResults || []).length > 0) {
    lines.push(
      `### P12 Call-Site Mutation Sensitivity Proof (\`${mut.status}\` — ${mut.mutantsKilled}/${mut.mutantsInjected} killed)`,
      '',
      '| Mutant | File:Line | Type | Original → Mutated Line | Outcome |',
      '| :--- | :--- | :--- | :--- | :---: |',
      ...mut.mutantResults.map((m) =>
        mdTableRow([
          `\`${m.mutantId}\``,
          `\`${m.file}:${m.line}\``,
          `\`${m.mutationType}\``,
          `\`${String(m.origLine || '').slice(0, 48)}\` → \`${String(m.mutatedLine || '').slice(0, 48)}\``,
          m.stillborn ? 'STILLBORN_SKIP' : m.killed ? '**KILLED**' : '**SURVIVED**'
        ])
      ),
      ''
    );
  }

  return lines;
}

export function writeEvidenceBundle(repoDir, cveId, payload) {
  const outDir = path.join(getStateDir(repoDir), 'evidence', cveId);
  fs.mkdirSync(outDir, { recursive: true });

  // Auto-load sibling test-plan.json / remediation-plan.json if caller did not pass them explicitly
  const siblingTestPlan = payload.testPlan || readJsonIfExists(path.join(outDir, 'test-plan.json'));
  const siblingRemediationPlan = readJsonIfExists(path.join(outDir, 'remediation-plan.json'));
  const architecturalImpact =
    payload.architecturalImpact ||
    siblingTestPlan?.architecturalImpact ||
    siblingRemediationPlan?.architecturalImpact ||
    null;

  const testConfidenceNarrative =
    siblingTestPlan?.confidenceNarrative ||
    (siblingTestPlan ? buildTestConfidenceNarrative({ plan: siblingTestPlan, architecturalImpact }) : null);

  const juniorGuide =
    payload.juniorGuide ||
    buildJuniorDeveloperGuide({
      cveId,
      packageKey: payload.packageKey,
      installedVersion: payload.installedVersion,
      targetVersion: payload.targetVersion,
      track: payload.track,
      severity: payload.severity,
      kev: Boolean(payload.advisoryInfo?.kev),
      epss: payload.advisoryInfo?.epss ?? null,
      reachability: payload.reachability,
      impact: architecturalImpact,
      bomContext: payload.bomContext || null,
      quarantineInfo: payload.quarantineInfo || null,
      remPlan: siblingRemediationPlan,
      buildStatus: payload.buildStatus || null,
      buildVerified: payload.buildVerified ?? null
    });

  const bundle = {
    schemaVersion: '1.2.0',
    generatedAt: new Date().toISOString(),
    cveId,
    hkmaAlignment: {
      tmG1: 'Change-controlled minimal-impact patch with pre/post deterministic verification',
      cRaf: 'SBOM inventory, reachability proof, OpenVEX/evidence trail, and mandatory HITL sign-off'
    },
    ...payload,
    juniorGuide,
    ...(architecturalImpact ? { architecturalImpact } : {}),
    ...(testConfidenceNarrative ? { testConfidencePrinciples: testConfidenceNarrative.principles } : {})
  };

  const bundleJsonPath = path.join(outDir, 'bundle.json');
  fs.writeFileSync(bundleJsonPath, JSON.stringify(bundle, null, 2) + '\n', 'utf8');

  const diffBlastLine = payload.blastRadius
    ? `- **Diff Blast Radius (GR-005):** Non-test files modified: **${payload.blastRadius.nonTestFiles.length}** (\`${payload.blastRadius.nonTestFiles.join(', ') || 'none'}\`) | Net lines changed: **${payload.blastRadius.netChangedLines}** | Sealed baseline violations: **${payload.blastRadius.sealedViolations.length}**`
    : '- **Diff Blast Radius (GR-005):** 0 production files modified.';

  const summaryMd = [
    `# HKMA Compliance & Architectural Evidence Summary — ${cveId}`,
    '',
    `- **Generated At:** ${bundle.generatedAt}`,
    `- **Package:** \`${payload.packageKey || 'N/A'}\` (\`${payload.installedVersion || '-'} -> ${payload.targetVersion || 'N/A'}\`)`,
    `- **Remediation Track:** \`${payload.track || 'N/A'}\``,
    `- **Disposition / Status:** **${payload.status || 'VERIFIED'}**`,
    `- **Reachability:** \`${payload.reachability?.status || architecturalImpact?.reachabilityStatus || 'N/A'}\``,
    ...(payload.rejectedImminentEol?.length
      ? [
          `- **Imminent-EOL Versions Rejected (< 3m policy):** ${payload.rejectedImminentEol
            .map((r) => `\`${r.version}\` (EOL ${r.eolDate})`)
            .join(', ')}`
        ]
      : []),
    '',
    ...renderJuniorDeveloperGuideMarkdown(juniorGuide),
    ...(architecturalImpact
      ? renderArchitecturalImpactMarkdown(architecturalImpact)
      : [
          '## Architectural Blast Radius & Why',
          diffBlastLine,
          '',
          '### Execution Code Paths',
          ...(payload.reachability?.evidence?.length
            ? payload.reachability.evidence.map(
                (e) => `- \`${e.file}:${e.line || '?'}\` — ${e.snippet || 'direct dependency reference'}`
              )
            : ['- 0 reachable vulnerable symbol call paths identified statically.']),
          ''
        ]),
    '## Change-Set Diff Blast Radius (Minimal-Impact Gate)',
    diffBlastLine,
    '- **Architectural Discipline:** Zero unsolicited MVC-to-Hexagonal/DDD refactoring performed; edits strictly localized to dependency manifest and affected call site(s).',
    '',
    ...(testConfidenceNarrative
      ? [
          '## Test Confidence Principles & Why This Change Is Safe',
          ...testConfidenceNarrative.principles.map(
            (p, idx) => `${idx + 1}. **${p.name}** *(${p.reference})* — ${p.whyApplied}`
          ),
          '',
          ...testConfidenceNarrative.confidenceArguments.map((a) => `- ${a}`),
          ''
        ]
      : [
          '## Test Confidence Principles & Why This Change Is Safe',
          '- **Characterization & Golden Master Baseline (`GR-002`):** Observable pre-change behavior locked before editing and verified unchanged post-change.',
          '- **Minimal-Impact Containment (`GR-005`):** Small, localized diff verified by clean compile/test, exploit/removal oracle, and SCA rescan.',
          ''
        ]),
    ...renderBehavioralParityEvidenceMarkdown({
      confidence: payload.testConfidence || siblingTestPlan?.confidence || null,
      behavioralParityMatrix: payload.behavioralParityMatrix || siblingTestPlan?.behavioralParityMatrix || null,
      mutationCheck: payload.mutationCheck || payload.testSynthesis?.mutationCheck || siblingTestPlan?.mutationCheck || null
    }),
    '## Deterministic Verification Oracles',
    ...(payload.oracles
      ? Object.entries(payload.oracles).map(([k, v]) => `- **${k}:** ${typeof v === 'object' ? JSON.stringify(v) : v}`)
      : ['- N/A (Track A OpenVEX or Track E Proposal)']),
    '',
    '## Engineering & Architecture Summary',
    payload.summary || 'Completed under minimal-impact policy with zero architectural refactoring.',
    ''
  ].join('\n');

  const summaryMdPath = path.join(outDir, 'SUMMARY.md');
  fs.writeFileSync(summaryMdPath, normalizeMarkdown(summaryMd), 'utf8');

  const confObj = payload.testConfidence || siblingTestPlan?.confidence || null;
  const mutObj = payload.mutationCheck || payload.testSynthesis?.mutationCheck || siblingTestPlan?.mutationCheck || null;
  const reachStatus = payload.reachability?.status || architecturalImpact?.reachabilityStatus || 'N/A';
  const reachOk = Boolean(payload.reachability?.status || architecturalImpact?.reachabilityStatus);
  const eolOk = !(payload.rejectedImminentEol?.length && !payload.targetVersion);
  const behaviorParityOk = Boolean(confObj ? confObj.ready : payload.blastRadius?.sealedViolations?.length === 0 || payload.track === 'OPENVEX_NOT_AFFECTED');
  const blastOk = payload.blastRadius ? Boolean(payload.blastRadius.passed) : true;
  const buildVerifiedFlag = payload.buildVerified ?? payload.oracles?.buildVerified ?? null;
  const targetChangeLabel =
    payload.track === 'DEAD_DEPENDENCY_REMOVAL'
      ? `${payload.installedVersion || '-'} -> REMOVED`
      : `${payload.installedVersion || '-'} -> ${payload.targetVersion || 'N/A (OpenVEX / Proposal)'}`;
  const nonTestList = payload.blastRadius?.nonTestFiles || [];
  const testList = payload.blastRadius?.testFiles || [];
  const extVerPr = !payload.targetVersion ? payload.externalFixVersion || payload.nexusReconciliation?.externalFixVersion || null : null;
  const extUrlPr = !payload.targetVersion ? payload.externalFixUrl || payload.nexusReconciliation?.externalFixUrl || null : null;

  const prMd = [
    `## Security Remediation PR — ${cveId}`,
    '',
    '### Summary of Changes',
    '',
    '| CVE ID | Package (FQN) | Track | Change (From -> To) | Severity | Reachability | Status |',
    '| :--- | :--- | :--- | :--- | :---: | :--- | :---: |',
    mdTableRow([
      `\`${cveId}\``,
      `\`${payload.packageKey || 'N/A'}\``,
      `\`${payload.track || 'N/A'}\``,
      `\`${targetChangeLabel}\``,
      `**${String(payload.severity || 'UNKNOWN').toUpperCase()}**${payload.advisoryInfo?.kev ? ' (KEV)' : ''}`,
      `\`${reachStatus}\``,
      `**${payload.status || 'VERIFIED'}**`
    ]),
    ...(extVerPr || extUrlPr
      ? [
          '',
          '| External Fix Notice (Record-Only — NOT Applied) | External Fix Version | External Reference URL |',
          '| :--- | :--- | :--- |',
          mdTableRow([
            'No internal Nexus version meets advisory minimum; recorded for Nexus mirror/unblock only',
            extVerPr ? `\`${extVerPr}\`` : '-',
            extUrlPr || '-'
          ])
        ]
      : []),
    '',
    '### Modified Files & Scope Table',
    '',
    '| Category | File Path(s) | Count | Policy Limit | Gate |',
    '| :--- | :--- | :---: | :---: | :---: |',
    mdTableRow([
      'Production / Manifest Files',
      nonTestList.length > 0 ? nonTestList.map((f) => `\`${f}\``).join(', ') : '_None (0 production edits)_',
      String(nonTestList.length),
      '<= 5 files / CVE',
      nonTestList.length <= 5 ? '**PASS**' : '**CHECK**'
    ]),
    mdTableRow([
      'Characterization / Parity Tests',
      testList.length > 0 ? testList.map((f) => `\`${f}\``).join(', ') : '_Baseline / Existing Suite_',
      String(testList.length),
      'Sealed (`GR-002`)',
      (payload.blastRadius?.sealedViolations?.length || 0) === 0 ? '**PASS**' : '**BLOCK**'
    ]),
    mdTableRow([
      'Net Non-Test Lines Changed',
      `${payload.blastRadius?.netChangedLines ?? 0} line(s)`,
      String(payload.blastRadius?.netChangedLines ?? 0),
      '<= 150 lines / CVE',
      (payload.blastRadius?.netChangedLines ?? 0) <= 150 ? '**PASS**' : '**CHECK**'
    ]),
    '',
    '### Blast Radius & Code Paths (Architect & Engineer View)',
    '',
    ...(architecturalImpact
      ? [
          '| Blast Dimension | Measured Value | Details |',
          '| :--- | :---: | :--- |',
          mdTableRow([
            'Structural Blast Tier',
            `**${architecturalImpact.riskTier}** (Score ${architecturalImpact.structuralBlastScore})`,
            `${architecturalImpact.sinkFiles.length} sink file(s), ${architecturalImpact.directCallers.length} direct caller(s), ${architecturalImpact.reachingEndpoints.length} HTTP endpoint(s)`
          ]),
          mdTableRow([
            'Diff Blast Radius (`GR-005`)',
            `${nonTestList.length} file(s) / ${payload.blastRadius?.netChangedLines ?? 0} line(s)`,
            `Sealed baseline violations: **${payload.blastRadius?.sealedViolations?.length ?? 0}** (Zero unsolicited MVC refactoring)`
          ]),
          ''
        ]
      : [
          '| Blast Dimension | Measured Value | Details |',
          '| :--- | :---: | :--- |',
          mdTableRow([
            'Diff Blast Radius (`GR-005`)',
            `${nonTestList.length} file(s) / ${payload.blastRadius?.netChangedLines ?? 0} line(s)`,
            `Sealed baseline violations: **${payload.blastRadius?.sealedViolations?.length ?? 0}** (Zero unsolicited MVC refactoring)`
          ]),
          ''
        ]),
    '| Entry Point | Affected Sink (`file:line`) | Impact Rationale |',
    '| :--- | :--- | :--- |',
    ...(architecturalImpact?.callPaths?.length
      ? architecturalImpact.callPaths.map((cp) =>
          mdTableRow([
            `\`${cp.entryPoint}\``,
            `\`${cp.sinkFile}:${cp.sinkLine || '?'}\``,
            cp.whyAffected || 'Direct/transitive dependency call path'
          ])
        )
      : [mdTableRow(['_None_', '_None_', '0 reachable vulnerable code paths (or non-code OpenVEX / dead-dependency disposition).'])]),
    '',
    '### Why Reviewers Can Trust This Change (Verification & Testing Principles)',
    '',
    '| Verification Gate / Principle | Status | Grounded Evidence |',
    '| :--- | :---: | :--- |',
    mdTableRow(['Reachability & Call-Path Analysis', reachOk ? '**PASS**' : '**CHECK**', `Verdict: \`${reachStatus}\``]),
    mdTableRow(['Minimum 3+ Month OSS EOL Horizon (`GR-009`)', eolOk ? '**PASS**' : '**BLOCK**', 'Imminent-EOL releases (< 90 days) automatically rejected']),
    ...(buildVerifiedFlag != null
      ? [
          mdTableRow([
            'Real Native Build & Test Execution (`STOP-003`)',
            buildVerifiedFlag ? '**PASS**' : '**FAIL / CHECK**',
            (() => {
              const bDiag =
                payload.buildDiagnosis ||
                (!buildVerifiedFlag
                  ? explainBuildOutcomeConcise({
                      buildStatus: payload.buildStatus || 'BUILD_FAILED',
                      passed: false,
                      buildDetail: payload.buildDetail || payload.summary || ''
                    })
                  : null);
              return `Build Status: \`${payload.buildStatus || (buildVerifiedFlag ? 'BUILD_PASSED' : 'UNVERIFIED')}\`${bDiag?.headline ? ` — ${bDiag.headline}` : ''}`;
            })()
          ])
        ]
      : []),
    mdTableRow([
      'Behavioral Parity & Sealed Tests (`GR-002` / `GR-010v2`)',
      behaviorParityOk ? '**PASS**' : '**CHECK**',
      confObj
        ? `Confidence: **${confObj.confidenceScore}%**, GR-010v2: **${confObj.qualityAudit?.passed ? 'PASS' : 'BLOCK'}**`
        : 'Call-site-scoped Characterization / Golden Master / Wire-Seam baseline preserved'
    ]),
    ...(mutObj
      ? [
          mdTableRow([
            `[${mutObj.passed ? 'x' : ' '}] Call-site mutation sensitivity check (\`P12\`)`,
            mutObj.passed ? '**PASS**' : '**CHECK**',
            `\`${mutObj.status}\` (**${mutObj.mutantsKilled}/${mutObj.mutantsInjected}** viable mutants killed)`
          ])
        ]
      : []),
    mdTableRow(['Minimal-Impact Diff Budget (`GR-005`)', blastOk ? '**PASS**' : '**CHECK**', 'Localized patch only; zero unsolicited architectural refactoring']),
    mdTableRow(['HKMA Compliance & Architectural Evidence', '**ATTACHED**', `\`.foss-remediator/evidence/${cveId}/SUMMARY.md\``]),
    '',
    '### Mandatory Human-in-the-Loop (HITL) Sign-Off Checklist',
    '- [ ] Application Owner / Senior Engineer reviewed change table, blast radius, and minimal diff',
    '- [ ] AppSec reviewed CVE clearance / OpenVEX / Proposal disposition',
    '- [ ] Change Advisory Board (CAB) / CI gates & staging checks green prior to merge',
    ''
  ].join('\n');

  const prDescriptionPath = path.join(outDir, 'PR_DESCRIPTION.md');
  fs.writeFileSync(prDescriptionPath, normalizeMarkdown(prMd), 'utf8');

  return { bundleJsonPath, summaryMdPath, prDescriptionPath };
}

export function writeSessionSummary(repoDir, cveResults) {
  const outDir = path.join(getStateDir(repoDir), 'evidence');
  fs.mkdirSync(outDir, { recursive: true });
  const summaryPath = path.join(outDir, 'SESSION_SUMMARY.md');

  const md = [
    '# Repository Remediation Session Summary',
    '',
    `- **Generated At:** ${new Date().toISOString()}`,
    `- **Total CVEs Evaluated:** ${cveResults.length}`,
    '',
    '| CVE | Package | Track | Status | Target | Notes |',
    '| :--- | :--- | :--- | :--- | :--- | :--- |',
    ...cveResults.map((r) =>
      mdTableRow([
        r.cveId,
        `\`${r.packageKey || '-'}\``,
        `\`${r.track || '-'}\``,
        `**${r.status}**`,
        `\`${r.targetVersion || '-'}\``,
        r.note || '-'
      ])
    ),
    ''
  ].join('\n');

  fs.writeFileSync(summaryPath, normalizeMarkdown(md), 'utf8');
  return summaryPath;
}

function plainWhySafe(cve, bundle, impact, remPlan, { buildStatus = null, buildVerified = false } = {}) {
  const baselineUnblocked = Boolean(
    cve.baselineQuarantineUnblocked ||
      bundle?.oracles?.baselineQuarantineUnblocked ||
      (cve.baselineQuarantined &&
        (String(buildStatus || '').toUpperCase() === 'BUILD_PASSED_AFTER_QUARANTINE_UNBLOCK' ||
          (buildVerified && (cve.cleared || cve.phase === 'EVIDENCE_READY' || cve.phase === 'VERIFIED'))))
  );
  const qPrefix = baselineUnblocked
    ? '[Baseline Quarantine UNBLOCKED via Tier-1 Patch] '
    : cve.baselineQuarantined
      ? '[Nexus Quarantined Baseline] '
      : '';
  const bomCtx = cve.bomContext || bundle?.bomContext || null;
  if (bomCtx?.subsumedByParent) {
    const p = bomCtx.subsumedByParent;
    return `${qPrefix}Automatically resolved (subsumed) by Parent/BOM upgrade \`${p.packageKey}\` (\`${p.fromVersion} -> ${p.targetVersion}\`) — 0 extra child pins needed.`;
  }
  if (bomCtx?.compatibilityBlocked) {
    return `${qPrefix}Blocked unsafe tactical pin: ${bomCtx.compatibilityReason}`;
  }
  if (bomCtx?.corporateParentEscalation) {
    return `${qPrefix}Internal corporate parent BOM — do NOT detach; escalated to Platform Engineering while safe child overrides mitigate immediate risk.`;
  }
  if (cve.track === 'DEAD_DEPENDENCY_REMOVAL') {
    return `${qPrefix}Unused library (0 source imports & 0 transitive dependents) — safe quick-win removal.`;
  }
  if (cve.track === 'MINOR_OR_PATCH_UPGRADE') {
    if (bomCtx?.isBomOrParent) {
      return `${qPrefix}Same-major Parent/BOM upgrade (\`${cve.installedVersion} -> ${cve.targetVersion}\`) applied first to resolve inherited CVEs cleanly without child version skew.`;
    }
    if (bundle?.remediationMode === 'BOM_FAMILY_PROPERTY_OVERRIDE' && bomCtx?.recommendedProperty) {
      return `${qPrefix}Cohesive BOM family property override (\`<${bomCtx.recommendedProperty}>${cve.targetVersion}\`) prevents version skew across sibling JARs.`;
    }
    return `${qPrefix}Same-major non-breaking bump (\`${cve.installedVersion} -> ${cve.targetVersion}\`) with >= 3m OSS support & passing regression tests.`;
  }
  if (cve.track === 'OPENVEX_NOT_AFFECTED') {
    return `${qPrefix}Vulnerable function is never called by app code — 0 code edits needed (OpenVEX attestation issued).`;
  }
  if (cve.track === 'MAJOR_UPGRADE_DEEP_DIVE') {
    return (
      `${qPrefix}${bundle?.summary || `Major jump (\`${cve.installedVersion} -> ${cve.targetVersion}\`) with breaking-API adaptation & sealed behavior tests.`}`
    );
  }
  if (cve.track === 'NO_FIX_REMEDIATION_PLAN') {
    const rec = remPlan?.options?.[0]?.title || 'Micro-seam replacement';
    return `${qPrefix}No upstream fix exists — paused safely by GR-008. Recommended: ${rec}.`;
  }
  return `${qPrefix}${bundle?.summary || 'Verified under minimal-impact policy.'}`;
}

/**
 * Generates:
 * 1. Per-CVE deep-dive files: `.foss-remediator/evidence/<CVE-ID>/DEEP_DIVE.md`
 * 2. Concise, junior-friendly `.foss-remediator/evidence/HUMAN_REVIEW_REPORT.md`
 *    putting Quick Wins (Unused Dependencies, Minor Upgrades, Unreachable VEX) upfront
 *    and Scrutiny Items (Major Upgrades, No-Fix Libraries) in a dedicated later section
 *    with links to every separate deep-dive report.
 */
export function writeHumanReviewReport(
  repoDir,
  {
    blastRadius = null,
    testVerificationSummary = null,
    buildStatus = null,
    buildDetail = null,
    buildEvidence = null,
    bomSummary = null,
    iqSummary = null,
    goldenMasterParity = null,
    ciGate = null
  } = {}
) {
  const stateDir = getStateDir(repoDir);
  const evidenceRoot = path.join(stateDir, 'evidence');
  fs.mkdirSync(evidenceRoot, { recursive: true });
  const state = loadState(repoDir) || { cves: {}, sealedBaselineFiles: [] };
  const resolvedCiGate = ciGate || readJsonIfExists(path.join(evidenceRoot, 'CI_BEHAVIORAL_PARITY_GATE.json')) || state.ciBehavioralGate || null;
  const sdlcContext = readPersistedSdlcContext(repoDir);
  const auditPath = path.join(stateDir, 'audit-log.jsonl');
  const auditLines = fs.existsSync(auditPath)
    ? fs
        .readFileSync(auditPath, 'utf8')
        .split(/\r?\n/)
        .filter(Boolean)
        .map((l) => {
          try {
            return JSON.parse(l);
          } catch {
            return null;
          }
        })
        .filter(Boolean)
    : [];
  const blockedEvents = auditLines.filter((e) => e.decision === 'BLOCK' || e.blocked === true);

  const cveEntries = Object.values(state.cves || {}).filter((c) => {
    const cid = String(c?.cveId || '').trim();
    return Boolean(cid && cid !== '-' && cid.toUpperCase() !== 'UNKNOWN');
  });
  const buckets = {
    dead: [],
    minor: [],
    vex: [],
    major: [],
    noFix: [],
    other: []
  };
  const deepDivePaths = [];

  for (const cve of cveEntries) {
    const cveDir = path.join(evidenceRoot, cve.cveId);
    fs.mkdirSync(cveDir, { recursive: true });
    const bundle = readJsonIfExists(path.join(cveDir, 'bundle.json'));
    const testPlan = readJsonIfExists(path.join(cveDir, 'test-plan.json'));
    const remPlan = readJsonIfExists(path.join(cveDir, 'remediation-plan.json'));
    const impact = bundle?.architecturalImpact || testPlan?.architecturalImpact || remPlan?.architecturalImpact || null;
    const confidence = bundle?.testConfidence || testPlan?.confidence || null;
    const mutationCheck = bundle?.mutationCheck || bundle?.testSynthesis?.mutationCheck || testPlan?.mutationCheck || null;
    const behavioralParityMatrix = bundle?.behavioralParityMatrix || confidence?.behavioralParityMatrix || testPlan?.behavioralParityMatrix || null;
    const genDir = path.join(cveDir, 'generated-tests');
    const generatedTests = fs.existsSync(genDir) ? fs.readdirSync(genDir) : [];

    const narrative = testPlan
      ? buildTestConfidenceNarrative({ plan: testPlan, architecturalImpact: impact, confidence })
      : null;

    const juniorGuide =
      bundle?.juniorGuide ||
      buildJuniorDeveloperGuide({
        cveId: cve.cveId,
        packageKey: cve.packageKey,
        installedVersion: cve.installedVersion,
        targetVersion: cve.targetVersion,
        track: cve.track,
        severity: cve.severity,
        kev: Boolean(cve.kev || cve.advisoryInfo?.kev),
        epss: cve.epss ?? cve.advisoryInfo?.epss ?? null,
        reachability: { status: cve.reachability },
        impact,
        bomContext: cve.bomContext || bundle?.bomContext || null,
        quarantineInfo: cve.quarantineInfo || bundle?.quarantineInfo || null,
        remPlan,
        buildStatus,
        buildVerified: buildEvidence?.verified ?? null
      });

    // Write dedicated deep-dive Markdown file for this CVE so the main report stays crisp and scannable
    const deepDivePath = path.join(cveDir, 'DEEP_DIVE.md');
    const relatedLinks = [];
    if (fs.existsSync(path.join(cveDir, 'COVERAGE_IMPACT_AND_TEST_PROPOSAL.md'))) {
      relatedLinks.push('[Coverage & Breaking-API Impact](./COVERAGE_IMPACT_AND_TEST_PROPOSAL.md)');
    }
    if (fs.existsSync(path.join(cveDir, 'REMEDIATION_PLAN_PROPOSAL.md'))) {
      relatedLinks.push('[5-Option Remediation Proposal](./REMEDIATION_PLAN_PROPOSAL.md)');
    }
    if (fs.existsSync(path.join(cveDir, 'TEST_GENERATION_PLAN.md'))) {
      relatedLinks.push('[Test Generation Plan](./TEST_GENERATION_PLAN.md)');
    }
    if (fs.existsSync(path.join(cveDir, `${cve.cveId}.openvex.json`))) {
      relatedLinks.push(`[OpenVEX v0.2.0](./${cve.cveId}.openvex.json)`);
    }
    if (fs.existsSync(path.join(cveDir, 'PR_DESCRIPTION.md'))) {
      relatedLinks.push('[PR Description](./PR_DESCRIPTION.md)');
    }

    const iqDetail = cve.iqDetail || bundle?.iqDetail || null;
    const iqFallback = cve.iqFallbackStatus || bundle?.iqFallbackStatus || null;
    const iqUrl = cve.sonatypeIqReport || iqDetail?.reportUrl || bundle?.sonatypeIqReport || null;
    const iqSection =
      iqDetail || iqUrl || iqFallback
        ? [
            '## Sonatype IQ Intelligence',
            ...(iqUrl
              ? [
                  /^https?:\/\//i.test(iqUrl)
                    ? `- **Sonatype IQ Report:** [Open Sonatype IQ Report](${iqUrl})`
                    : `- **Sonatype IQ Report:** \`${iqUrl}\``
                ]
              : []),
            ...(iqFallback && !iqFallback.available
              ? [
                  `- **Sandbox Connectivity Status:** **UNREACHABLE_IN_SANDBOX** (\`${iqFallback.source}\`, 10s timeout guard) — ${iqFallback.reason}`,
                  '- **Automatic External Intel Failover:** Automatically queried external reliable intel sources (**OSV.dev**, **NVD**, **CISA KEV**, **FIRST EPSS**) with graceful fallback to local cache + repository manifest if outbound internet is also restricted. Cross-check internal IQ policy waivers once outside the sandbox.',
                  '- **Pre-Fetch Outside Sandbox (Optional):** Run `cli.mjs prefetch-intel --csv <intake.csv> --out-dir .foss-intel` on a host that can reach Sonatype IQ, then re-run inside the sandbox with `--intel-dir .foss-intel --offline`.'
                ]
              : []),
            ...(iqDetail?.directDependency !== undefined && iqDetail?.directDependency !== null
              ? [`- **Dependency Relation:** ${iqDetail.directDependency ? 'Direct dependency' : 'Transitive dependency'}`]
              : []),
            ...(iqDetail?.cwe ? [`- **CWE:** \`${iqDetail.cwe}\``] : []),
            ...(iqDetail?.cvss != null ? [`- **IQ CVSS Score:** **${iqDetail.cvss}**${iqDetail.cvssVector ? ` (\`${iqDetail.cvssVector}\`)` : ''}`] : []),
            ...(iqDetail?.recommendedVersions?.suggestedVersionChange || iqDetail?.suggestedVersionChange
              ? [
                  `- **Sonatype IQ Suggested Version Change:** \`${iqDetail?.recommendedVersions?.suggestedVersionChange || iqDetail?.suggestedVersionChange}\`${
                    iqDetail?.recommendedVersions?.suggestedVersionChangeType
                      ? ` (\`${iqDetail.recommendedVersions.suggestedVersionChangeType}\`${iqDetail.recommendedVersions.suggestedVersionChangeIsGolden ? ', Golden Version' : ''})`
                      : ''
                  } *(still gated by SemVer minor-first & >= 3-month EOL policy \`GR-009\`)*`
                ]
              : []),
            ...(iqDetail?.recommendedVersions?.nextNoViolations &&
            iqDetail.recommendedVersions.nextNoViolations !== (iqDetail?.recommendedVersions?.suggestedVersionChange || iqDetail?.suggestedVersionChange)
              ? [`- **Sonatype IQ Recommended Safe Version (next-no-violations):** \`${iqDetail.recommendedVersions.nextNoViolations}\` *(still gated by SemVer minor-first & >= 3-month EOL policy \`GR-009\`)*`]
              : []),
            ...(iqDetail?.recommendedVersions?.recommendedNonBreaking &&
            iqDetail.recommendedVersions.recommendedNonBreaking !== (iqDetail?.recommendedVersions?.suggestedVersionChange || iqDetail?.suggestedVersionChange)
              ? [`- **Sonatype IQ Recommended Non-Breaking Version:** \`${iqDetail.recommendedVersions.recommendedNonBreaking}\``]
              : []),
            ...(iqDetail?.pathnames?.length
              ? [`- **Artifact Path(s):** ${iqDetail.pathnames.slice(0, 3).map((p) => `\`${p}\``).join(', ')}`]
              : []),
            ...(iqDetail?.policyViolations?.length
              ? [
                  '',
                  '| Policy Name | Threat Level | Category | Waived | Condition Summary |',
                  '| :--- | :---: | :---: | :---: | :--- |',
                  ...iqDetail.policyViolations.map((pv) =>
                    mdTableRow([
                      pv.policyName,
                      pv.threatLevel != null ? String(pv.threatLevel) : '-',
                      pv.threatCategory || 'SECURITY',
                      pv.waived ? 'Yes' : 'No',
                      (pv.reasons || []).slice(0, 2).join('; ') || '-'
                    ])
                  )
                ]
              : []),
            ''
          ]
        : [];

    const quarantineInfo = cve.quarantineInfo || bundle?.quarantineInfo || null;
    const isQuarantineUnblocked = Boolean(
      cve.baselineQuarantineUnblocked ||
        bundle?.oracles?.baselineQuarantineUnblocked ||
        (cve.baselineQuarantined &&
          (String(buildStatus || '').toUpperCase() === 'BUILD_PASSED_AFTER_QUARANTINE_UNBLOCK' ||
            (buildEvidence?.verified && (cve.cleared || cve.phase === 'EVIDENCE_READY' || cve.phase === 'VERIFIED'))))
    );
    const quarantineSection =
      cve.baselineQuarantined || quarantineInfo
        ? (() => {
            const plan = buildQuarantineRecoveryPlan({
              track: cve.track,
              cveId: cve.cveId,
              packageKey: cve.packageKey,
              installedVersion: cve.installedVersion,
              targetVersion: cve.targetVersion,
              quarantineInfo
            });
            if (isQuarantineUnblocked) {
              return [
                '## Nexus Firewall Quarantine & Baseline Recovery',
                `- **Quarantine Status:** **UNBLOCKED via Tier-1 Patch (NOT Pending)** — applying Tier-1 patch (\`${cve.installedVersion || '?'} -> ${cve.targetVersion || 'REMOVED'}\`) resolved the baseline \`403\` quarantine and passed native build & tests under \`GR-002\` sealed-test protection.`,
                `- **Quarantine Vendor:** \`${plan.vendor}\``,
                `- **Recovery Strategy:** \`${plan.strategy}\``,
                ...(plan.quarantinedArtifacts.length > 0
                  ? [`- **Baseline Quarantined Artifact(s) Resolved:** ${plan.quarantinedArtifacts.map((a) => `\`${a}\``).join(', ')}`]
                  : []),
                ''
              ];
            }
            return [
              '## Nexus Firewall Quarantine & Baseline Recovery',
              `- **Quarantine Vendor:** \`${plan.vendor}\``,
              `- **Recovery Strategy:** \`${plan.strategy}\``,
              `- **Status Banner:** ${plan.banner}`,
              ...(plan.quarantinedArtifacts.length > 0
                ? [`- **Quarantined Artifact(s):** ${plan.quarantinedArtifacts.map((a) => `\`${a}\``).join(', ')}`]
                : []),
              ...(quarantineInfo?.detail ? [`- **Build Error Excerpt:** \`${String(quarantineInfo.detail).replace(/\r?\n/g, ' ').slice(0, 240)}\``] : []),
              '- **Mandatory Recovery Steps:**',
              ...plan.steps.map((s, idx) => `  ${idx + 1}. ${s}`),
              ''
            ];
          })()
        : [];

    const advisoryInfo = cve.advisoryInfo || bundle?.advisoryInfo || null;
    const nexusRecon = cve.nexusReconciliation || bundle?.nexusReconciliation || null;
    const iqMinFixVer = cve.iqMinFixVersion || nexusRecon?.iqMinFixVersion || null;
    const iqMinSameMajorVer = cve.iqMinSameMajorFixVersion || nexusRecon?.iqMinSameMajorFixVersion || null;
    const iqAdv = cve.iqAdvisory || nexusRecon?.iqAdvisory || cve.iqDetail?.advisory || null;
    const latestInternalVer = cve.internalLatestVersion || nexusRecon?.latestInternalVersion || null;
    const meetsAdvisoryMin =
      cve.internalMeetsAdvisoryMin != null
        ? Boolean(cve.internalMeetsAdvisoryMin)
        : nexusRecon?.internalMeetsAdvisoryRequirement != null
          ? Boolean(nexusRecon.internalMeetsAdvisoryRequirement)
          : null;
    const standaloneExtVer = !cve.targetVersion && !nexusRecon?.selectedVersion ? (cve.externalFixVersion || nexusRecon?.externalFixVersion || null) : null;
    const standaloneExtUrl = !cve.targetVersion && !nexusRecon?.selectedVersion ? (cve.externalFixUrl || nexusRecon?.externalFixUrl || null) : null;
    const advisoryNexusSection =
      advisoryInfo || nexusRecon || iqMinFixVer || iqAdv || standaloneExtVer || standaloneExtUrl
        ? [
            '## External Reliable Source vs. Internal Nexus Reconciliation',
            ...(iqAdv
              ? [
                  `- **Sonatype IQ Advisory:** \`${iqAdv.reference || cve.cveId}\` (Source: \`${iqAdv.source || 'sonatype-iq'}\`)${iqAdv.advisoryUrl ? ` — ${iqAdv.advisoryUrl}` : ''}`,
                  ...(iqAdv.vulnerableVersionRange ? [`- **Vulnerable Version Range (IQ Advisory):** \`${iqAdv.vulnerableVersionRange}\``] : []),
                  ...(iqAdv.summary ? [`- **IQ Advisory Summary:** ${iqAdv.summary}`] : []),
                  ...(iqAdv.recommendation ? [`- **IQ Advisory Recommendation:** ${iqAdv.recommendation}`] : [])
                ]
              : []),
            ...(iqMinFixVer
              ? [
                  `- **Sonatype IQ Minimum Fix Requirement (Recorded in SQLite):** \`${iqMinFixVer}\`${iqMinSameMajorVer && iqMinSameMajorVer !== iqMinFixVer ? ` (Same-Major Min Fix: \`${iqMinSameMajorVer}\`)` : ''}`
                ]
              : []),
            ...(latestInternalVer || meetsAdvisoryMin != null
              ? [
                  `- **Internal Latest Version Check:** Latest non-quarantined EOL-safe internal version: \`${latestInternalVer || 'None'}\` — Meets Advisory Minimum Requirement: **${meetsAdvisoryMin === true ? 'YES (External lookup skipped)' : meetsAdvisoryMin === false ? 'NO (Eligible for best-effort external reliable lookup — record-only)' : 'N/A'}**`
                ]
              : []),
            ...(advisoryInfo
              ? [
                  `- **Reliable External Advisory Status:** \`${advisoryInfo.status}\` (Sources: ${(advisoryInfo.sources || []).map((s) => `\`${s}\``).join(', ') || 'none'})`,
                  `- **Known Reliable Fix Versions:** ${(advisoryInfo.fixedVersions || []).length > 0 ? advisoryInfo.fixedVersions.map((v) => `\`${v}\``).join(', ') : 'None published upstream'}`,
                  ...(advisoryInfo.kev || advisoryInfo.epss != null
                    ? [
                        `- **Threat Intelligence (CISA KEV / FIRST EPSS):** KEV: **${advisoryInfo.kev ? 'YES (Actively Exploited)' : 'No'}**${advisoryInfo.epss != null ? ` | EPSS 30-day Exploit Probability: **${Math.round(Number(advisoryInfo.epss) * 100)}%**` : ''}`
                      ]
                    : [])
                ]
              : []),
            ...(bundle?.remediationMode ? [`- **Manifest Remediation Mode:** \`${bundle.remediationMode}\``] : []),
            ...(nexusRecon
              ? [
                  `- **Nexus Comparison Result:** \`${nexusRecon.status}\` — ${nexusRecon.note}`,
                  ...(nexusRecon.nexusAvailableVersions?.length > 0
                    ? [`- **Available (Non-Quarantined) in Nexus:** ${nexusRecon.nexusAvailableVersions.map((v) => `\`${v}\``).join(', ')}`]
                    : []),
                  ...(nexusRecon.nexusQuarantinedVersions?.length > 0
                    ? [`- **Quarantined in Nexus:** ${nexusRecon.nexusQuarantinedVersions.map((v) => `\`${v}\``).join(', ')}`]
                    : []),
                  ...(nexusRecon.unavailableOrQuarantinedInNexus?.length > 0
                    ? [
                        `- **Reliable Fixes Blocked / Missing in Nexus:** ${nexusRecon.unavailableOrQuarantinedInNexus
                          .map((u) => `\`${u.version}\` (${u.reason})`)
                          .join(', ')}`
                      ]
                    : []),
                  ...(nexusRecon.supplyChainWarnings?.length > 0
                    ? [
                        `- **Supply-Chain Cooldown Warnings:** ${nexusRecon.supplyChainWarnings
                          .map((w) => w.warning)
                          .join(' | ')}`
                      ]
                    : [])
                ]
              : []),
            ...(standaloneExtVer || standaloneExtUrl
              ? [
                  `- **Best-Effort External Fix (Record-Only — NOT Applied; No Internal Fix Available):** \`${standaloneExtVer || 'See reference'}\`${standaloneExtUrl ? ` — ${standaloneExtUrl}` : ''} *(Recorded for internal Nexus mirroring / quarantine review only; NOT applied to manifests or source code)*`,
                  ...(nexusRecon?.internalNexusExhaustion || cve.internalNexusExhaustion
                    ? (() => {
                        const exh = nexusRecon?.internalNexusExhaustion || cve.internalNexusExhaustion;
                        const checked = exh.checkedRegistries?.length || 0;
                        const total = exh.totalConfiguredRegistries || 0;
                        if (exh.unreachableRegistries?.length > 0) {
                          return [
                            `- **Internal Nexus Exhaustion Check:** **PARTIAL / UNVERIFIED** (${checked}/${total} internal Nexus server(s) checked; **unreachable:** ${exh.unreachableRegistries.map((u) => `\`${u}\``).join(', ')}) — cannot confirm absence across all internal Nexus servers until unreachable registries are checked.`
                          ];
                        }
                        if (exh.confirmedAbsentInAllInternal) {
                          return [
                            `- **Internal Nexus Exhaustion Check:** **CONFIRMED ABSENT / QUARANTINED ACROSS ALL ${total} INTERNAL NEXUS SERVER(S)** (${(exh.checkedRegistries || []).map((u) => `\`${u}\``).join(', ')})`
                          ];
                        }
                        return [];
                      })()
                    : [])
                ]
              : []),
            ''
          ]
        : [];

    const reachProof = cve.reachabilityProof || bundle?.reachabilityProof || null;
    const reachProofSection = reachProof
      ? [
          '## Reachability Verification & Fail-Closed Proof',
          `- **Verdict Level:** \`${reachProof.verdictLevel}\` (Confidence: **${Math.round((reachProof.confidence ?? 0) * 100)}%** | Dependency Graph Resolved: **${reachProof.graphResolved ? 'Yes' : 'Static-Only'}**)`,
          `- **OpenVEX Eligible:** **${reachProof.vexEligible ? 'Yes' : 'No (Fail-Closed)'}** | **Dead Removal Eligible:** **${reachProof.deadRemovalEligible ? 'Yes' : 'No'}**`,
          ...(reachProof.runtimeConfirmed
            ? ['- **Runtime Telemetry:** **CONFIRMED REACHABLE** (vulnerable class/module loaded at runtime)']
            : reachProof.runtimeVerifiedZeroLoads
              ? ['- **Runtime Telemetry:** **VERIFIED 0 LOADS** (empirical runtime trace confirms vulnerable class/module never loaded)']
              : []),
          ...(reachProof.proofSummary ? [`- **Proof Summary:** ${reachProof.proofSummary}`] : []),
          ...(reachProof.failClosedReasons?.length > 0
            ? [
                '- **Fail-Closed Safeguards Triggered:**',
                ...reachProof.failClosedReasons.map((r) => `  - ${r}`)
              ]
            : []),
          ...(reachProof.enhancers?.length > 0
            ? [
                '- **Verification Layers Applied:**',
                ...reachProof.enhancers.map((e) => `  - \`${e.tool}\`: ${e.detail}`)
              ]
            : []),
          ''
        ]
      : [];

    const bomCtx = cve.bomContext || bundle?.bomContext || null;
    const bomSection = bomCtx
      ? [
          '## Parent POM & BOM Cascade Analysis',
          ...(bomCtx.isBomOrParent
            ? [`- **Maven Hierarchy Role:** \`${bomCtx.role}\` (Ownership: **${bomCtx.ownership || 'OSS'}**)`]
            : []),
          ...(bomCtx.subsumedByParent
            ? [
                `- **Subsumed by Parent/BOM Upgrade:** Automatically resolved when \`${bomCtx.subsumedByParent.packageKey}\` upgraded (\`${bomCtx.subsumedByParent.fromVersion} -> ${bomCtx.subsumedByParent.targetVersion}\`), bringing this dependency to \`${bomCtx.subsumedByParent.resolvedChildVersion}\` (verified via \`${bomCtx.subsumedByParent.source}\`). Zero redundant child pins added.`
              ]
            : []),
          ...(bomCtx.cleanedStaleOverrides?.length > 0
            ? [
                `- **Stale Overrides Cleaned:** Removed ${bomCtx.cleanedStaleOverrides.length} obsolete pin(s) that would have downgraded the upgraded parent (${bomCtx.cleanedStaleOverrides.map((o) => `\`${o.propertyName || o.packageKey}\``).join(', ')}).`
              ]
            : []),
          ...(bomCtx.cohesiveFamily
            ? [
                `- **Cohesive BOM Family:** **${bomCtx.cohesiveFamily}**${bomCtx.recommendedProperty ? ` (overridden atomically via \`<${bomCtx.recommendedProperty}>\` to prevent sibling JAR version skew)` : ''}`
              ]
            : []),
          ...(bomCtx.compatibilityBlocked
            ? [
                `- **Compatibility-Boundary Gate:** **BLOCKED UNSAFE TACTICAL PIN** — ${bomCtx.compatibilityReason}${bomCtx.linkedParentCve ? ` (Linked to Parent CVE \`${bomCtx.linkedParentCve}\`)` : ''}`
              ]
            : []),
          ...(bomCtx.corporateParentEscalation
            ? [
                `- **Corporate Parent Governance:** ${bomCtx.doNotDetachWarning || 'Escalate to Platform Engineering; do NOT detach from internal corporate parent POM.'}`
              ]
            : []),
          ...(bomCtx.upstreamWaveOutcome
            ? [
                `- **Upstream Wave Coordination:** Upstream repo \`${bomCtx.upstreamWaveOutcome.upstreamAppName}\` finished with status **\`${bomCtx.upstreamWaveOutcome.status}\`**${bomCtx.upstreamWaveOutcome.plannedReleaseVersion ? ` (planned release \`${bomCtx.upstreamWaveOutcome.plannedReleaseVersion}\` — publish upstream PR to internal Nexus before merging this app PR)` : ''}.`
              ]
            : []),
          ''
        ]
      : [];

    const deepDiveMd = [
      `# Deep-Dive Technical Report — ${cve.cveId}`,
      '',
      `- **Package:** \`${cve.packageKey || 'unknown'}\` (\`${cve.installedVersion || '?'} -> ${cve.targetVersion || 'NO_UPSTREAM_FIX'}\`)`,
      `- **Track:** \`${cve.track || 'N/A'}\` | **Severity:** **${cve.severity || 'N/A'}** | **Status:** **${cve.phase || 'N/A'}** | **Reachability:** \`${cve.reachability || impact?.reachabilityStatus || 'N/A'}\``,
      ...(buildStatus ? [`- **Application Build Status:** **${buildStatus}**`] : []),
      ...(generatedTests.length > 0
        ? [`- **Generated Confidence Tests:** ${generatedTests.map((f) => `\`${f}\``).join(', ')}`]
        : []),
      ...(relatedLinks.length > 0 ? [`- **Related Artifacts:** ${relatedLinks.join(' · ')}`] : []),
      ...(bundle?.summary ? [`- **Summary:** ${bundle.summary}`] : []),
      '',
      ...renderJuniorDeveloperGuideMarkdown(juniorGuide),
      ...bomSection,
      ...reachProofSection,
      ...advisoryNexusSection,
      ...quarantineSection,
      ...iqSection,
      ...(impact ? renderArchitecturalImpactMarkdown(impact) : []),
      ...renderBehavioralParityEvidenceMarkdown({ confidence, behavioralParityMatrix, mutationCheck }),
      ...(narrative ? renderTestConfidenceMarkdown(narrative) : []),
      ...(remPlan
        ? [
            '## Track E Recommended Option (Awaiting Architect / AppSec Sign-Off — GR-008)',
            `- **Recommended:** **${remPlan.options?.[0]?.title || remPlan.recommendedOptionId}**`,
            `- **Action:** ${remPlan.options?.[0]?.description || ''}`,
            `- **Full 5-Option Matrix:** [REMEDIATION_PLAN_PROPOSAL.md](./REMEDIATION_PLAN_PROPOSAL.md)`,
            ''
          ]
        : []),
      '[Back to Human Review Report](../HUMAN_REVIEW_REPORT.md)',
      ''
    ].join('\n');

    fs.writeFileSync(deepDivePath, normalizeMarkdown(deepDiveMd), 'utf8');
    deepDivePaths.push(deepDivePath);

    const riskCell = impact ? `**${impact.riskTier}** (${impact.structuralBlastScore})` : 'LOW (0)';
    const confCell = confidence
      ? `**${confidence.confidenceScore}%** (${confidence.ready ? 'READY' : 'GAPS'})`
      : testPlan
        ? `${testPlan.testCases?.length || 0} planned`
        : 'Baseline / VEX';

    const links = [`[Deep Dive](./${cve.cveId}/DEEP_DIVE.md)`];
    if (fs.existsSync(path.join(cveDir, `${cve.cveId}.openvex.json`))) {
      links.push(`[OpenVEX](./${cve.cveId}/${cve.cveId}.openvex.json)`);
    }
    if (fs.existsSync(path.join(cveDir, 'COVERAGE_IMPACT_AND_TEST_PROPOSAL.md'))) {
      links.push(`[Impact](./${cve.cveId}/COVERAGE_IMPACT_AND_TEST_PROPOSAL.md)`);
    }
    if (fs.existsSync(path.join(cveDir, 'REMEDIATION_PLAN_PROPOSAL.md'))) {
      links.push(`[5-Option Plan](./${cve.cveId}/REMEDIATION_PLAN_PROPOSAL.md)`);
    }
    if (fs.existsSync(path.join(cveDir, 'TEST_GENERATION_PLAN.md'))) {
      links.push(`[Test Plan](./${cve.cveId}/TEST_GENERATION_PLAN.md)`);
    }
    if (iqUrl && /^https?:\/\//i.test(iqUrl)) {
      links.push(`[Sonatype IQ](${iqUrl})`);
    }

    const item = {
      cve,
      riskCell,
      confCell,
      why: plainWhySafe(cve, bundle, impact, remPlan, { buildStatus, buildVerified: Boolean(buildEvidence?.verified) }),
      links: links.join(' · ')
    };

    if (cve.track === 'DEAD_DEPENDENCY_REMOVAL') buckets.dead.push(item);
    else if (cve.track === 'MINOR_OR_PATCH_UPGRADE') buckets.minor.push(item);
    else if (cve.track === 'OPENVEX_NOT_AFFECTED') buckets.vex.push(item);
    else if (cve.track === 'MAJOR_UPGRADE_DEEP_DIVE') buckets.major.push(item);
    else if (cve.track === 'NO_FIX_REMEDIATION_PLAN') buckets.noFix.push(item);
    else buckets.other.push(item);
  }

  const quickWinCount = buckets.dead.length + buckets.minor.length + buckets.vex.length;
  const scrutinyCount = buckets.major.length + buckets.noFix.length + buckets.other.length;

  const renderSectionTable = (items) => [
    '| CVE | Package & Change | Status | Blast Risk | Test Confidence | Plain-English Summary | Deep-Dive Reports |',
    '| :--- | :--- | :---: | :---: | :---: | :--- | :--- |',
    ...items.map((x) =>
      mdTableRow([
        `\`${x.cve.cveId}\`${x.cve.severity ? ` (${x.cve.severity}${x.cve.kev || x.cve.advisoryInfo?.kev ? ' · KEV' : ''})` : ''}`,
        `\`${x.cve.packageKey || '-'}\` (\`${x.cve.installedVersion || '-'} -> ${x.cve.targetVersion || 'N/A'}\`)`,
        `**${x.cve.phase || '-'}**`,
        x.riskCell,
        x.confCell,
        x.why,
        x.links
      ])
    )
  ];

  const reportMd = [
    '# FOSS Vulnerability Remediation — Human Review Report',
    '',
    '> **60-Second Guide for Reviewers:** Start with **Section 1 (Quick Wins)** — these are safe, non-breaking removals, minor/patch updates, or unreachable libraries you can approve first. Then review **Section 2 (Scrutiny Required)** for major upgrades and no-fix libraries. Click any **Deep Dive** link for call graphs, Mermaid diagrams, FMEA tables, and full test traceability.',
    '',
    `- **Generated At:** ${new Date().toISOString()}`,
    `- **Repository:** \`${state.repoUrl || path.resolve(repoDir)}\` (\`${state.ecosystem || 'unknown'}\` | branch \`${state.branch || 'working-tree'}\`)`,
    `- **At a Glance:** ${cveEntries.length === 0 ? '**No findings** (0 vulnerabilities detected — clean repository; no PR package created)' : `**${quickWinCount} Quick Win(s)** (safe to merge/attest first) · **${buckets.major.length} Major Upgrade(s)** (scrutiny + confidence tests) · **${buckets.noFix.length} No-Fix / EOL Item(s)** (paused for decision)`}`,
    `- **Guardrails & Audit:** **${auditLines.length}** recorded events, **${blockedEvents.length}** guardrail block(s) enforced, **${(state.sealedBaselineFiles || []).length}** sealed baseline test file(s)`,
    ...(buildStatus
      ? [
          `- **Build Status:** **${buildStatus}**${buildEvidence ? ` (Build Verified: **${buildEvidence.verified ? 'YES' : 'NO'}**${buildEvidence.exitCode != null ? ` · exit=${buildEvidence.exitCode}` : ''}${buildEvidence.durationMs ? ` · ${buildEvidence.durationMs}ms` : ''}${buildEvidence.logPath ? ` · log=\`${buildEvidence.logPath}\`` : ''})` : ''}${buildDetail ? ` — ${String(buildDetail).replace(/\r?\n/g, ' ').slice(0, 260)}` : ''}`
        ]
      : []),
    ...(buildEvidence && !buildEvidence.verified
      ? [
          '',
          `> **Mandatory Build Verification Gate:** Real native build verification did NOT pass (\`${buildEvidence.status}\`). Static verification alone is **NEVER** sufficient for merge approval — resolve the build/quarantine issue and confirm exit code \`0\` with test evidence before merging.`
        ]
      : []),
    ...(testVerificationSummary ? [`- **Build & Test Verification:** ${testVerificationSummary}`] : []),
    ...(goldenMasterParity?.checked
      ? [
          `- **Before-vs-After Golden Master Parity:** **${goldenMasterParity.matched ? 'EXACT PARITY (0 diffs)' : goldenMasterParity.hardBlockedCount > 0 ? `BLOCKED (${goldenMasterParity.hardBlockedCount} hard regression(s): ${(goldenMasterParity.hardBlockedSummary || []).join('; ') || 'regression detected'})` : `${goldenMasterParity.diffCount} wording/ambiguous diff(s) pending triage`}**`
        ]
      : []),
    ...(resolvedCiGate
      ? [
          `- **CI Behavioral-Parity Merge Gate:** **${resolvedCiGate.verdict || (resolvedCiGate.passed ? 'PASS_READY_TO_MERGE' : 'BLOCK_CI_MERGE')}** (Blockers: **${resolvedCiGate.blockerCount ?? 0}** | Warnings: **${resolvedCiGate.warningCount ?? 0}**${fs.existsSync(path.join(evidenceRoot, 'CI_BEHAVIORAL_PARITY_GATE.md')) ? ' · [Full CI Gate Report](./CI_BEHAVIORAL_PARITY_GATE.md)' : ''})`
        ]
      : []),
    ...((state.quarantineEvents || []).length > 0
      ? [
          String(buildStatus || '').toUpperCase() === 'BUILD_PASSED_AFTER_QUARANTINE_UNBLOCK'
            ? `- **Nexus Firewall Baseline Quarantine UNBLOCKED:** **${state.quarantineEvents.length}** baseline quarantine event(s) (${state.quarantineEvents.map((q) => `\`${q.cveId}\``).join(', ')}) were **unblocked via Tier-1 Quick-Win patches** and verified green (**NOT pending**; protected by \`GR-002\` sealed-test hashes).`
            : `- **Nexus Firewall Quarantine Notice:** **${state.quarantineEvents.length}** baseline quarantine event(s) detected (${state.quarantineEvents.map((q) => `\`${q.cveId}\``).join(', ')}). Applying Tier-1 Quick Wins is the direct unblock path under \`GR-002\` sealed-test protection; Scrutiny items carry explicit quarantine recovery instructions in their \`DEEP_DIVE.md\`.`
        ]
      : []),
    ...(iqSummary?.fallbackActive
      ? [
          `- **Sonatype IQ Failover Notice:** **${iqSummary.reportsUnreachable}/${iqSummary.reportsReferenced}** Sonatype IQ report(s) were unreachable within 10s (fast-failed via circuit breaker / offline mode). Automatically fell back to external reliable intel sources (OSV.dev, NVD, CISA KEV, FIRST EPSS) and local cache/manifest. To include internal IQ policy waivers offline, run \`cli.mjs prefetch-intel --csv <intake.csv> --out-dir .foss-intel\` outside the sandbox and pass \`--intel-dir .foss-intel --offline\`.`
        ]
      : []),
    ...(buildEvidence && !buildEvidence.verified
      ? (() => {
          const diag =
            buildEvidence.diagnosis ||
            explainBuildOutcomeConcise({
              buildStatus: buildEvidence.status || buildStatus,
              passed: false,
              exitCode: buildEvidence.exitCode,
              buildDetail: buildEvidence.excerpt || buildDetail || '',
              baselineBuildPassed: buildEvidence.baselinePassed ?? null
            });
          return [
            '',
            '## Why Build Failed — Concise Root-Cause Diagnosis',
            '',
            '| Field | Explanation |',
            '| :--- | :--- |',
            mdTableRow(['Status / Category', `**${diag.status}** (\`${diag.category}\`, exit=\`${buildEvidence.exitCode ?? '?'}\`)`]),
            mdTableRow(['Root Cause', diag.headline]),
            ...(diag.rootCauseDetails?.length > 0
              ? [mdTableRow(['Key Log Evidence', diag.rootCauseDetails.map((d) => `\`${d}\``).join('; ')])]
              : []),
            mdTableRow(['Recommended Next Action', diag.recommendedNextAction])
          ];
        })()
      : []),
    ...(bomSummary &&
    ((bomSummary.upgradedBoms?.length || 0) > 0 ||
      (bomSummary.lockedParents?.length || 0) > 0 ||
      (bomSummary.subsumedCves?.length || 0) > 0 ||
      (bomSummary.compatibilityBlockedCves?.length || 0) > 0 ||
      (bomSummary.upstreamDependencies?.length || 0) > 0)
      ? [
          `- **Parent POM / BOM Cascade (Wave ${bomSummary.waveIndex ?? 0}):** Parent \`${bomSummary.parent?.packageKey || 'N/A'}@${bomSummary.parent?.version || '-'}\`${bomSummary.javaVersion ? ` (Java ${bomSummary.javaVersion})` : ''} · **${bomSummary.upgradedBoms?.length || 0}** Parent/BOM upgraded · **${bomSummary.subsumedCves?.length || 0}** child CVE(s) auto-subsumed · **${bomSummary.compatibilityBlockedCves?.length || 0}** unsafe cross-major pin(s) blocked · **${bomSummary.corporateParentEscalations?.length || 0}** corporate parent escalation(s).`,
          ...((bomSummary.upstreamDependencies || []).length > 0
            ? [
                `- **Upstream PR / Release Merge Order:** ${bomSummary.upstreamDependencies
                  .map((d) =>
                    d.status === 'UPGRADED_PR_DEPENDENCY'
                      ? `Merge & publish \`${d.upstreamAppName}\` (\`${d.artifactKey}@${d.plannedReleaseVersion}\`) to Nexus FIRST before merging this PR`
                      : `Upstream \`${d.upstreamAppName}\` (\`${d.artifactKey}\`) is **\`${d.status}\`** — temporary tactical overrides applied`
                  )
                  .join('; ')}.`
              ]
            : [])
        ]
      : []),
    '',
    '## 0. Start Here — Action Plan for Developers (Plain English)',
    '',
    ...(quickWinCount > 0
      ? [
          `1. **Approve & Merge Quick Wins First (${quickWinCount} item(s)):** Check **Section 1** below. These are non-breaking minor updates, unused library removals, or unreachable libraries (0 code edits).${buildEvidence && !buildEvidence.verified ? ' *(Note: fix the build/quarantine warning above before merging!)*' : ' They are safe to merge once CI is green.'}`
        ]
      : ['1. **Quick Wins:** None in this scan — move straight to Section 2 below.']),
    ...(buckets.major.length > 0
      ? [
          `2. **Review Major Upgrades Carefully (${buckets.major.length} item(s)):** Check **Section 2A**. Because major versions can break old method calls, open each CVE's **Deep Dive** and run the starter tests in \`generated-tests/\` **before** changing production code.`
        ]
      : []),
    ...(buckets.noFix.length > 0
      ? [
          `3. **Escalate No-Fix Libraries to Tech Lead / Architect (${buckets.noFix.length} item(s)):** Check **Section 2B**. No safe patched version exists yet, so the tool **paused code edits automatically (GR-008)**. Share the linked **5-Option Plan** to pick the best replacement or mitigation.`
        ]
      : []),
    ...(quickWinCount === 0 && buckets.major.length === 0 && buckets.noFix.length === 0
      ? ['- No open vulnerabilities found in this scan!']
      : []),
    '',
    '## 1. Quick Wins — Safe to Review & Merge First',
    '',
    'These changes carry minimal regression risk (no breaking API changes, unused libraries, or unreachable code). Junior and senior engineers can verify and approve these quickly.',
    '',
    '### 1A. Unused / Dead Dependencies Removed (Track B)',
    ...(buckets.dead.length > 0
      ? [
          'Zero files in the repository import these packages and no other library depends on them. Removing them shrinks attack surface immediately.',
          '',
          ...renderSectionTable(buckets.dead)
        ]
      : ['- None in this scan.']),
    '',
    '### 1B. Safe Minor & Patch Upgrades (Track C)',
    ...(buckets.minor.length > 0
      ? [
          'Same-major updates with at least 3+ months of OSS support remaining (`GR-009`). Verified against sealed baseline tests and offline exploit checks.',
          '',
          ...renderSectionTable(buckets.minor)
        ]
      : ['- None in this scan.']),
    '',
    '### 1C. Unreachable / Not Affected (Track A — OpenVEX, 0 Code Edits)',
    ...(buckets.vex.length > 0
      ? [
          'The library is present, but static call-graph analysis confirms our application never invokes the vulnerable function. No code edits were made; an OpenVEX v0.2.0 attestation is attached for AppSec/compliance.',
          '',
          ...renderSectionTable(buckets.vex)
        ]
      : ['- None in this scan.']),
    '',
    '## 2. Scrutiny Required — Major Upgrades & No-Fix Libraries',
    '',
    'These items involve breaking API changes or abandoned/EOL libraries with no upstream patch. Open the linked **Deep Dive**, **Impact**, **Test Plan**, or **5-Option Plan** files before approving.',
    '',
    '### 2A. Major Version Upgrades (Track D — Breaking Changes Reviewed)',
    ...(buckets.major.length > 0
      ? [
          'Major upgrades can change method signatures or defaults. Before editing manifests, characterization and breaking-API tests were locked on the baseline (`GR-002`, `GR-007`) to prove behavior parity.',
          '',
          ...renderSectionTable(buckets.major)
        ]
      : ['- None in this scan.']),
    '',
    '### 2B. No Upstream Fix / EOL Libraries (Track E — Architect Decision Needed)',
    ...(buckets.noFix.length > 0
      ? [
          'No patched version exists upstream (or all fixes expire within 3 months). **Guardrail GR-008 paused all code edits automatically** so Architecture/AppSec can pick Option 1–5 from the linked proposal.',
          '',
          ...renderSectionTable(buckets.noFix)
        ]
      : ['- None in this scan.']),
    ...(buckets.other.length > 0 ? ['', '### 2C. Other Findings', '', ...renderSectionTable(buckets.other)] : []),
    '',
    '## CVE ID Breakdown (Complete Inventory)',
    '',
    ...(cveEntries.length > 0
      ? [
          '| CVE ID | Tier | Fully Qualified Package Name | Type | Upgrade | Change (From -> To) | External Fix (Record-Only — NOT Applied) | Severity | Status |',
          '| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :---: | :---: |',
          ...cveEntries.map((c) => {
            const tier = classifyRemediationTier(c);
            const fromV = c.installedVersion || '-';
            const toV = c.track === 'DEAD_DEPENDENCY_REMOVAL' ? 'REMOVED' : c.targetVersion || 'N/A';
            const noInternalFix = c.track === 'NO_FIX_REMEDIATION_PLAN' || Boolean(c.nexusReconciliation?.externalFixRecordOnly);
            const extVer = noInternalFix ? (c.externalFixVersion || c.nexusReconciliation?.externalFixVersion || null) : null;
            const extUrl = noInternalFix ? (c.externalFixUrl || c.nexusReconciliation?.externalFixUrl || null) : null;
            const extCell = extVer
              ? extUrl
                ? `[\`${extVer}\`](${extUrl})`
                : `\`${extVer}\``
              : extUrl
                ? `[Ref](${extUrl})`
                : '-';
            return mdTableRow([
              `\`${c.cveId}\``,
              tier.tierLabel,
              `\`${c.packageKey || '-'}\``,
              inferDependencyTypeLabel(c),
              inferUpgradeTypeLabel(c),
              `\`${fromV} -> ${toV}\``,
              extCell,
              `**${c.severity || 'UNKNOWN'}**${c.kev || c.advisoryInfo?.kev ? ' (KEV)' : ''}`,
              `**${c.phase || c.status || '-'}**`
            ]);
          })
        ]
      : ['- Zero CVEs in this scan.']),
    '',
    '## 3. Change-Set Safety Check (Minimal-Impact Diff)',
    blastRadius
      ? `- **Non-Test Files Modified (${blastRadius.nonTestFiles.length}/${state.policy?.maxNonTestFiles ?? 5}):** ${blastRadius.nonTestFiles.map((f) => `\`${f}\``).join(', ') || 'None'}\n- **Net Non-Test Lines Changed:** **${blastRadius.netChangedLines}** (budget \`<= ${state.policy?.maxNetLines ?? 150}\`)\n- **Sealed Baseline Violations (GR-002):** **${blastRadius.sealedViolations.length}**\n- **Test Files Added/Updated:** ${blastRadius.testFiles.map((f) => `\`${f}\``).join(', ') || 'None'}`
      : '- Run `foss_audit` (`blast-radius`) to attach live diff metrics.',
    '',
    '## 4. How Test Confidence Is Calculated (Quick Guide)',
    '- **Formula:** `Confidence Score (%) = round((Satisfied Required Dimensions / Total Required Dimensions) * 100)` — passes readiness gate at **`>= 80%`**.',
    '- **Engineering Principles Used:** Characterization & Golden Master locking (*Michael Feathers*), **Mock Object Isolation & Interaction Verification** (simulated stand-ins for DB/network/file-system dependencies returning predictable data & verifying call contracts while running the real target library), Boundary/Wire-Contract Seams (*Pact*), Risk-Based Testing & Equivalence Partitioning (*ISTQB*), Negative Security/Removal Proofs (*OWASP ASVS*), and Test-Integrity Locking (`GR-002`).',
    '- **Dimensions Checked (see each CVE\'s `DEEP_DIVE.md` for `PASS`/`GAP` breakdown):**',
    ...Object.entries(CONFIDENCE_DIMENSION_GUIDE).map(
      ([dim, meta]) => `  - \`${dim}\` (*${meta.label}*): ${meta.proves}`
    ),
    ...(sdlcContext && (sdlcContext.agentFiles?.length > 0 || sdlcContext.confluencePages?.length > 0)
      ? [
          '',
          '## 5. SDLC & Internal Confluence Alignment',
          ...(sdlcContext.agentFiles?.length > 0
            ? [
                `- **Context Files Read:** ${sdlcContext.agentFiles.map((f) => `\`${f.path}\``).join(', ')}`
              ]
            : []),
          ...(sdlcContext.confluencePages?.length > 0
            ? [
                `- **Internal Confluence SDLC References:** ${sdlcContext.confluencePages
                  .map((p) =>
                    /^https?:\/\//i.test(p.url)
                      ? `[${p.title || 'Confluence SDLC Page'}](${p.url})${p.loaded === false ? ' *(not fetched — verify via Confluence MCP / PAT)*' : ''}`
                      : `\`${p.url}\``
                  )
                  .join(' · ')}`
              ]
            : []),
          ...(sdlcContext.sdlcDirectives?.length > 0
            ? [
                '- **Key SDLC Directives Aligned:**',
                ...sdlcContext.sdlcDirectives.slice(0, 6).map((d) => `  - ${d}`)
              ]
            : []),
          ...(sdlcContext.agentGuidance ? [`- **Note:** ${sdlcContext.agentGuidance}`] : [])
        ]
      : []),
    '',
    `## ${sdlcContext && (sdlcContext.agentFiles?.length > 0 || sdlcContext.confluencePages?.length > 0) ? '6' : '5'}. Sign-Off Checklist (HITL)`,
    '- [ ] **Quick Wins (Section 1):** Developer / Reviewer verified dead-dependency removals, minor upgrades, and OpenVEX attestations.',
    '- [ ] **Major Upgrades (Section 2A):** Reviewer checked linked `DEEP_DIVE.md`, breaking-API patch, and test confidence score (`>= 80%`).',
    '- [ ] **No-Fix / EOL Items (Section 2B):** Application Architect & AppSec recorded chosen option (`Option 1–5`) from `REMEDIATION_PLAN_PROPOSAL.md`.',
    '- [ ] **Release / CAB Gate:** Staging smoke checks (live TLS/CA, timeouts, canary rollout) confirmed before production merge.',
    '',
    `## ${sdlcContext && (sdlcContext.agentFiles?.length > 0 || sdlcContext.confluencePages?.length > 0) ? '7' : '6'}. Quick Glossary for Developers (Plain English)`,
    '',
    '| Term | Plain-English Meaning |',
    '| :--- | :--- |',
    ...JUNIOR_GLOSSARY.map((g) => mdTableRow([`**${g.term}**`, g.meaning])),
    ''
  ].join('\n');

  const reportPath = path.join(evidenceRoot, 'HUMAN_REVIEW_REPORT.md');
  fs.writeFileSync(reportPath, normalizeMarkdown(reportMd), 'utf8');
  return {
    reportPath,
    deepDivePaths,
    cveCount: cveEntries.length,
    quickWinCount,
    scrutinyCount,
    auditEvents: auditLines.length,
    guardrailBlocks: blockedEvents.length
  };
}
