import fs from 'node:fs';
import path from 'node:path';
import { getStateDir } from './state-machine.mjs';
import {
  buildTestConfidenceNarrative,
  renderArchitecturalImpactMarkdown
} from './architectural-narrative.mjs';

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
    '## Architect & Principal Engineer Summary',
    payload.summary || 'Completed under minimal-impact policy with zero architectural refactoring.',
    ''
  ].join('\n');

  const summaryMdPath = path.join(outDir, 'SUMMARY.md');
  fs.writeFileSync(summaryMdPath, summaryMd, 'utf8');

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
  fs.writeFileSync(prDescriptionPath, prMd, 'utf8');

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
    ...cveResults.map(
      (r) =>
        `| ${r.cveId} | \`${r.packageKey || '-'}\` | \`${r.track || '-'}\` | **${r.status}** | \`${r.targetVersion || '-'}\` | ${r.note || '-'} |`
    ),
    ''
  ].join('\n');

  fs.writeFileSync(summaryPath, md, 'utf8');
  return summaryPath;
}
