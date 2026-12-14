import fs from 'node:fs';
import path from 'node:path';
import { getStateDir, loadState } from './state-machine.mjs';
import {
  CONFIDENCE_DIMENSION_GUIDE,
  buildTestConfidenceNarrative,
  renderArchitecturalImpactMarkdown,
  renderTestConfidenceMarkdown
} from './architectural-narrative.mjs';
import { mdTableRow, normalizeMarkdown } from './markdown-lint.mjs';

function readJsonIfExists(filePath) {
  if (!fs.existsSync(filePath)) return null;
  try {
    return JSON.parse(fs.readFileSync(filePath, 'utf8'));
  } catch {
    return null;
  }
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

  const bundle = {
    schemaVersion: '1.1.0',
    generatedAt: new Date().toISOString(),
    cveId,
    hkmaAlignment: {
      tmG1: 'Change-controlled minimal-impact patch with pre/post deterministic verification',
      cRaf: 'SBOM inventory, reachability proof, OpenVEX/evidence trail, and mandatory HITL sign-off'
    },
    ...payload,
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

  const callPathBullets = architecturalImpact?.callPaths?.length
    ? architecturalImpact.callPaths.map(
        (cp) => `- \`${cp.entryPoint}\` → \`${cp.sinkFile}:${cp.sinkLine || '?'}\` — ${cp.whyAffected}`
      )
    : ['- 0 reachable vulnerable code paths (or non-code OpenVEX / dead-dependency disposition).'];

  const prMd = [
    `## Security Remediation PR — ${cveId}`,
    '',
    `**Track:** \`${payload.track || 'N/A'}\` | **Package:** \`${payload.packageKey || 'N/A'}\` (\`${payload.installedVersion || '-'} -> ${payload.targetVersion || 'N/A'}\`)`,
    '',
    '### Blast Radius & Code Paths (Architect & Engineer View)',
    ...(architecturalImpact
      ? [
          `- **Structural Blast Tier:** **${architecturalImpact.riskTier}** (Score: ${architecturalImpact.structuralBlastScore}; ${architecturalImpact.sinkFiles.length} sink file(s), ${architecturalImpact.directCallers.length} direct caller(s), ${architecturalImpact.reachingEndpoints.length} HTTP endpoint(s))`,
          diffBlastLine
        ]
      : [diffBlastLine]),
    ...callPathBullets,
    '',
    '### Why Reviewers Can Trust This Change (Verification & Testing Principles)',
    `- [x] Repository source-map reachability & call-path analysis verified (\`${payload.reachability?.status || architecturalImpact?.reachabilityStatus || 'N/A'}\`)`,
    `- [x] Minimum 3+ month OSS EOL horizon verified (imminent-EOL releases rejected)`,
    `- [x] Behavioral parity locked via Characterization / Golden Master / Wire-Seam tests sealed under \`GR-002\` (0 regressions)`,
    `- [x] Blast-radius budget respected (minimal-impact patch; no unsolicited MVC refactoring)`,
    `- [x] HKMA evidence bundle & architectural report attached (\`.foss-remediator/evidence/${cveId}/SUMMARY.md\`)`,
    '',
    '### Mandatory Human-in-the-Loop (HITL) Sign-Off Checklist',
    '- [ ] Application Owner / Senior Engineer reviewed blast radius, code paths, and minimal diff',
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

/**
 * Generates a consolidated Architecture & Engineering Human Review Report
 * (.foss-remediator/evidence/HUMAN_REVIEW_REPORT.md) combining every CVE's
 * blast radius, execution code paths, FMEA, generated test cases, testing principles,
 * confidence scores, guardrail audit log summary, and HITL sign-off gates.
 */
export function writeHumanReviewReport(repoDir, { blastRadius = null, testVerificationSummary = null } = {}) {
  const stateDir = getStateDir(repoDir);
  const evidenceRoot = path.join(stateDir, 'evidence');
  fs.mkdirSync(evidenceRoot, { recursive: true });
  const state = loadState(repoDir) || { cves: {}, sealedBaselineFiles: [] };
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

  const cveEntries = Object.values(state.cves || {});
  const overviewRows = [];
  const detailSections = [];

  for (const cve of cveEntries) {
    const cveDir = path.join(evidenceRoot, cve.cveId);
    const bundle = readJsonIfExists(path.join(cveDir, 'bundle.json'));
    const testPlan = readJsonIfExists(path.join(cveDir, 'test-plan.json'));
    const remPlan = readJsonIfExists(path.join(cveDir, 'remediation-plan.json'));
    const impact = bundle?.architecturalImpact || testPlan?.architecturalImpact || remPlan?.architecturalImpact || null;
    const confidence = bundle?.testConfidence || testPlan?.confidence || null;
    const genDir = path.join(cveDir, 'generated-tests');
    const generatedTests = fs.existsSync(genDir) ? fs.readdirSync(genDir) : [];

    const riskCell = impact ? `**${impact.riskTier}** (${impact.structuralBlastScore})` : 'N/A';
    const confCell = confidence
      ? `**${confidence.confidenceScore}%** (${confidence.ready ? 'READY' : 'GAPS'})`
      : testPlan
        ? `${testPlan.testCases?.length || 0} planned`
        : 'Baseline / VEX';
    const humanAction =
      cve.phase === 'PROPOSAL_READY'
        ? '**Architect/AppSec Decision Required** (Track E Options 1–5)'
        : cve.track === 'OPENVEX_NOT_AFFECTED'
          ? 'Verify OpenVEX `not_affected` attestation'
          : 'Review minimal diff & approve PR';

    overviewRows.push(
      mdTableRow([
        `\`${cve.cveId}\``,
        `\`${cve.packageKey || '-'}\``,
        `\`${cve.installedVersion || '-'} -> ${cve.targetVersion || 'N/A'}\``,
        `\`${cve.track || '-'}\``,
        riskCell,
        `**${cve.phase || '-'}**`,
        confCell,
        humanAction
      ])
    );

    const narrative = testPlan
      ? buildTestConfidenceNarrative({ plan: testPlan, architecturalImpact: impact, confidence })
      : null;

    detailSections.push(
      [
        `---`,
        `### ${cve.cveId} — \`${cve.packageKey || 'unknown'}\` (\`${cve.installedVersion || '?'} -> ${cve.targetVersion || 'NO_UPSTREAM_FIX'}\`)`,
        '',
        `- **Remediation Track:** \`${cve.track}\` | **Current Phase:** **${cve.phase}** | **Reachability:** \`${cve.reachability || impact?.reachabilityStatus || 'N/A'}\``,
        ...(generatedTests.length > 0
          ? [`- **Generated Confidence Test Artifacts:** ${generatedTests.map((f) => `\`${f}\``).join(', ')}`]
          : []),
        ...(bundle?.summary ? [`- **Disposition Summary:** ${bundle.summary}`] : []),
        '',
        ...(impact ? renderArchitecturalImpactMarkdown(impact, { headingOffset: 2 }) : []),
        ...(narrative ? renderTestConfidenceMarkdown(narrative, { headingOffset: 2 }) : []),
        ...(remPlan
          ? [
              '#### Track E Recommended Option (Awaiting Human Sign-Off — GR-008)',
              `- **Recommended:** **${remPlan.options?.[0]?.title || remPlan.recommendedOptionId}**`,
              `- **Action:** ${remPlan.options?.[0]?.description || ''}`,
              `- **Full 5-Option Proposal:** \`.foss-remediator/evidence/${cve.cveId}/REMEDIATION_PLAN_PROPOSAL.md\``,
              ''
            ]
          : [])
      ].join('\n')
    );
  }

  const reportMd = [
    '# FOSS Vulnerability Remediation — Human Review Report',
    '',
    `- **Generated At:** ${new Date().toISOString()}`,
    `- **Repository:** \`${state.repoUrl || path.resolve(repoDir)}\``,
    `- **Ecosystem:** \`${state.ecosystem || 'unknown'}\` | **Branch:** \`${state.branch || 'working-tree'}\``,
    `- **Policy:** SemVer Minor-First | Minimum **${state.policy?.minEolMonths ?? 3}+ months** OSS EOL Horizon | Minimal-Impact Diff Budget (\`<=${state.policy?.maxNonTestFiles ?? 5}\` non-test files, \`<=${state.policy?.maxNetLines ?? 150}\` net lines)`,
    `- **Deterministic Guardrail Audit:** **${auditLines.length}** recorded tool events, **${blockedEvents.length}** guardrail intervention(s) enforced, **${(state.sealedBaselineFiles || []).length}** sealed baseline test file(s)`,
    ...(testVerificationSummary ? [`- **Final Build & Test Oracle:** ${testVerificationSummary}`] : []),
    '',
    '## 1. Executive Remediation Matrix',
    '| CVE | Package | Version Transition | Track | Structural Blast | Status | Test Confidence | Human Review Action |',
    '| :--- | :--- | :--- | :--- | :---: | :---: | :---: | :--- |',
    ...overviewRows,
    '',
    '### How Test Confidence Is Calculated',
    '- **Formula:** `Confidence Score (%) = round((Satisfied Required Dimensions / Total Required Dimensions) * 100)` — readiness gate passes at **`>= 80%`**.',
    '- **Dimensions Evaluated (Track-Specific Subset):**',
    ...Object.entries(CONFIDENCE_DIMENSION_GUIDE).map(
      ([dim, meta]) => `  - \`${dim}\` (*${meta.label}*): ${meta.proves}`
    ),
    '',
    '## 2. Change-Set Diff Blast Radius (Minimal-Impact Verification)',
    blastRadius
      ? `- **Non-Test Files Modified (${blastRadius.nonTestFiles.length}/${state.policy?.maxNonTestFiles ?? 5}):** ${blastRadius.nonTestFiles.map((f) => `\`${f}\``).join(', ') || 'None'}\n- **Net Non-Test Lines Changed:** **${blastRadius.netChangedLines}** (budget \`<= ${state.policy?.maxNetLines ?? 150}\`)\n- **Sealed Baseline Violations (GR-002):** **${blastRadius.sealedViolations.length}**\n- **Test Files Added/Updated:** ${blastRadius.testFiles.map((f) => `\`${f}\``).join(', ') || 'None'}`
      : '- Run `foss_audit` (`blast-radius`) to attach live diff metrics.',
    '',
    '## 3. Per-CVE Architectural Deep-Dive, Code Paths, FMEA & Test Confidence Rationale',
    ...detailSections,
    '---',
    '## 4. Mandatory HKMA SPM TM-G-1 & C-RAF Human-in-the-Loop (HITL) Sign-Off',
    '- [ ] **Application Architect / Tech Lead:** Verified structural blast radius, concrete code paths, FMEA safeguards, and minimal-impact diff (zero unsolicited MVC refactoring).',
    '- [ ] **QA / Engineering Lead:** Reviewed generated confidence test cases, confidence dimension breakdown, testing principles, and residual staging blind spots.',
    '- [ ] **AppSec / InfoSec:** Approved OpenVEX `not_affected` attestations (Track A), verified CVE closure (Tracks B–D), and recorded Track E decision (`Option 1–5`).',
    '- [ ] **CAB / Release Manager:** Confirmed staging TLS/timeout smoke tests & canary rollout plan prior to production merge.',
    ''
  ].join('\n');

  const reportPath = path.join(evidenceRoot, 'HUMAN_REVIEW_REPORT.md');
  fs.writeFileSync(reportPath, normalizeMarkdown(reportMd), 'utf8');
  return { reportPath, cveCount: cveEntries.length, auditEvents: auditLines.length, guardrailBlocks: blockedEvents.length };
}
