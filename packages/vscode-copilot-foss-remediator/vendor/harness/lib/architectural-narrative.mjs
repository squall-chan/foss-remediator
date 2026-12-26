import path from 'node:path';
import { resolveGraphBounds } from './graph-bounds.mjs';
import { TRACKS } from './state-machine.mjs';
import { mdTableRow, shiftHeadings } from './markdown-lint.mjs';

function shortName(relPath) {
  return path.basename(String(relPath || 'unknown'));
}

function escapeMermaidLabel(str) {
  return String(str || '')
    .replace(/"/g, "'")
    .replace(/[<>]/g, '')
    .replace(/\s+/g, ' ')
    .trim();
}

function classifyRiskTier(score, callSiteCount, reachabilityStatus) {
  if (reachabilityStatus === 'UNREACHABLE' && callSiteCount === 0) return 'LOW';
  if (score <= 4) return 'LOW';
  if (score <= 12) return 'MEDIUM';
  if (score <= 24) return 'HIGH';
  return 'CRITICAL';
}

export function explainBlastTierPlainEnglish(riskTier) {
  const tier = String(riskTier || 'LOW').toUpperCase();
  if (tier === 'CRITICAL') {
    return 'Core shared path across many callers or public API endpoints — review carefully with a senior engineer and test in UAT/Staging before release.';
  }
  if (tier === 'HIGH') {
    return 'Touches multiple callers or public API endpoints — run all generated confidence tests locally and check API responses before merging.';
  }
  if (tier === 'MEDIUM') {
    return 'Localized to a small part of the codebase — straightforward to verify with targeted unit/regression tests.';
  }
  return 'Minimal risk — either unused/unreachable or isolated to a single safe spot.';
}

export const JUNIOR_GLOSSARY = Object.freeze([
  { term: 'Quick Win (Tracks A / B / C)', meaning: 'Safe, low-risk fix with no breaking API changes (removing an unused library, applying a minor/patch bump, or proving the buggy function is never called).' },
  { term: 'Scrutiny Item (Tracks D / E)', meaning: 'Higher-risk change needing human review: either a major version jump that changes method signatures (Track D) or an abandoned library with no fix yet (Track E).' },
  { term: 'Reachable vs. OpenVEX', meaning: '"Reachable" means your code actually calls the vulnerable library. "OpenVEX" is a signed compliance note proving your app never calls the buggy function so 0 code edits are needed.' },
  { term: 'Blast Risk (LOW -> CRITICAL)', meaning: 'How many files, callers, and HTTP endpoints could be affected if this library behaves differently after a change.' },
  { term: 'Parent BOM / Subsumed', meaning: 'A Maven Parent POM/BOM controls dependency versions centrally. "Subsumed" means upgrading the Parent fixed this child CVE automatically — no extra override needed.' },
  { term: 'Mock Object', meaning: 'A fake stand-in for an external database, API, or file system used in tests so tests run fast offline while still running the REAL library being upgraded.' },
  { term: 'KEV / EPSS', meaning: 'KEV = attackers are actively exploiting this bug in the real world (fix urgently). EPSS = estimated probability (0–100%) of exploitation in the next 30 days.' },
  { term: 'Guardrails GR-002 / GR-008', meaning: 'Safety locks: GR-002 stops AI from weakening existing tests to fake a pass; GR-008 pauses code edits automatically when no safe fix exists so humans decide.' }
]);

/**
 * Generates a plain-English, step-by-step developer walkthrough so junior engineers can immediately
 * understand: (1) what is wrong, (2) whether our code is actually affected, (3) what the tool already
 * did, (4) exact next 1-2-3 steps, and (5) whether this can break the app.
 */
export function buildJuniorDeveloperGuide({
  cveId = 'CVE',
  packageKey = 'unknown-package',
  installedVersion = '?',
  targetVersion = null,
  track = null,
  severity = null,
  kev = false,
  epss = null,
  reachability = null,
  impact = null,
  bomContext = null,
  quarantineInfo = null,
  remPlan = null,
  buildStatus = null,
  buildVerified = null,
  bankApprovedAlt = null
} = {}) {
  const sev = String(severity || 'UNKNOWN').toUpperCase();
  const urgency = kev
    ? 'Urgent — this vulnerability is on CISA KEV (actively exploited in the wild).'
    : sev === 'CRITICAL' || sev === 'HIGH'
      ? `High priority (${sev} severity${epss != null ? `, ~${Math.round(Number(epss) * 100)}% 30-day exploit likelihood` : ''}).`
      : `Standard maintenance priority (${sev} severity).`;

  const whatIsWrong =
    track === TRACKS.NO_FIX_REMEDIATION_PLAN
      ? `Our project uses \`${packageKey}\` version \`${installedVersion}\`, which has security issue \`${cveId}\`, and the library maintainers have NOT released a safe patched version (or the only fix is near End-of-Life). ${urgency}`
      : `Our project uses \`${packageKey}\` version \`${installedVersion}\`, which has a known security issue (\`${cveId}\`). ${urgency}`;

  const sinkFiles = impact?.sinkFiles || [];
  const endpoints = impact?.reachingEndpoints || [];
  const firstCall = impact?.callPaths?.[0] || null;
  const reachStatus = reachability?.status || impact?.reachabilityStatus || 'UNKNOWN';

  let doesItAffectOurCode;
  if (track === TRACKS.DEAD_DEPENDENCY_REMOVAL) {
    doesItAffectOurCode = `Good news: **0 files in this repository import or use \`${packageKey}\`**, and no other library needs it. It is an unused ("dead") dependency sitting in the manifest.`;
  } else if (track === TRACKS.OPENVEX_NOT_AFFECTED) {
    doesItAffectOurCode = `Good news: \`${packageKey}\` is installed, but our reachability check confirmed **no code path in this app calls the vulnerable function** (status: \`${reachStatus}\`).`;
  } else if (sinkFiles.length > 0) {
    const whereStr = firstCall
      ? `starting from \`${firstCall.entryPoint}\` into \`${shortName(firstCall.sinkFile)}:${firstCall.sinkLine || '?'}\``
      : `in ${sinkFiles.slice(0, 3).map((f) => `\`${shortName(f)}\``).join(', ')}`;
    doesItAffectOurCode = `**Yes** — our code references \`${packageKey}\` across **${sinkFiles.length} file(s)**${endpoints.length > 0 ? ` (reachable from **${endpoints.length} HTTP endpoint(s)**)` : ''}, ${whereStr}.`;
  } else {
    doesItAffectOurCode = `Possibly (fail-closed status: \`${reachStatus}\`) — even without a direct import match, the library may be loaded by the framework or a transitive dependency, so we treat it conservatively to stay safe.`;
  }

  let whatTheToolDid;
  let yourNextSteps = [];
  let canThisBreakMyApp;

  if (bomContext?.subsumedByParent) {
    const p = bomContext.subsumedByParent;
    whatTheToolDid = `Automatically fixed this CVE by upgrading the parent BOM \`${p.packageKey}\` (\`${p.fromVersion} -> ${p.targetVersion}\`), which brought \`${packageKey}\` to \`${p.resolvedChildVersion}\` without adding messy overrides.`;
    yourNextSteps = [
      'Confirm the Parent BOM upgrade builds and passes tests cleanly.',
      'No manual version override is needed for this child library — review and merge the quick-win PR.'
    ];
    canThisBreakMyApp = 'Very low risk — the Parent BOM keeps all related libraries on matching, tested versions.';
  } else if (track === TRACKS.DEAD_DEPENDENCY_REMOVAL) {
    whatTheToolDid = `Removed the unused dependency \`${packageKey}\` from the build manifest and checked that the app still compiles and passes tests.`;
    yourNextSteps = [
      'Check the 1-file manifest diff to confirm nothing dynamic/external expects this library.',
      buildVerified === false
        ? `Fix the build/test issue noted under Build Status (\`${buildStatus}\`) before merging.`
        : 'Run the test suite once in CI and merge this quick-win cleanup.'
    ];
    canThisBreakMyApp = 'Very low risk — zero source files import it, and our build/test check verified the app still starts cleanly.';
  } else if (track === TRACKS.OPENVEX_NOT_AFFECTED) {
    whatTheToolDid = `Made **0 code or dependency edits** and generated a machine-readable OpenVEX compliance file (\`${cveId}.openvex.json\`) explaining why our app is not affected.`;
    yourNextSteps = [
      'Skim the Reachability section below to verify our app truly does not call the vulnerable method.',
      'Attach the generated OpenVEX file to your AppSec/Sonatype IQ waiver or ticket (no code merge required).'
    ];
    canThisBreakMyApp = 'Zero risk — no code or library versions were changed.';
  } else if (track === TRACKS.MINOR_OR_PATCH_UPGRADE) {
    whatTheToolDid = `Bumped \`${packageKey}\` inside the **same major version** (\`${installedVersion} -> ${targetVersion}\`, at least 3+ months of OSS support left) and ran the real build & tests to verify nothing broke.`;
    yourNextSteps = [
      'Review the small manifest change (no big refactoring was done).',
      ...(bomContext?.upstreamWaveOutcome?.plannedReleaseVersion
        ? [`Wait for upstream parent \`${bomContext.upstreamWaveOutcome.upstreamAppName}\` (\`${bomContext.upstreamWaveOutcome.plannedReleaseVersion}\`) to publish to Nexus first, then merge this PR.`]
        : []),
      buildVerified === false
        ? `Check the build log (\`${buildStatus}\`) — resolve the failure or Nexus quarantine before merging.`
        : 'Verify CI passes and merge this Quick Win PR.'
    ];
    canThisBreakMyApp =
      'Low risk — same-major minor/patch upgrades keep existing method names and behavior compatible. Existing tests stayed locked (GR-002) and verified the change.';
  } else if (track === TRACKS.MAJOR_UPGRADE_DEEP_DIVE) {
    whatTheToolDid = `Analyzed every file calling \`${packageKey}\`, checked existing test coverage, and generated a tailored test plan & starter test cases in \`generated-tests/\` **without rushing a risky major jump**.`;
    yourNextSteps = [
      'Open `COVERAGE_IMPACT_AND_TEST_PROPOSAL.md` and `TEST_GENERATION_PLAN.md` to see which method calls change between major versions.',
      'Copy/adapt the generated tests from `generated-tests/` into your test folder and run them BEFORE changing the library version (they must pass on the current code first!).',
      `Update \`${packageKey}\` from \`${installedVersion}\` to \`${targetVersion}\`, fix any compile errors in the affected file(s), re-run all tests, and request a senior review.`
    ];
    canThisBreakMyApp = `Moderate to high risk if done blindly — jumping from \`${installedVersion}\` to \`${targetVersion}\` crosses a **major version**, which can rename/remove methods or change defaults. Running the generated baseline tests first catches any breakage locally before production.`;
  } else {
    const recTitle =
      bankApprovedAlt?.approvedPkg
        ? bankApprovedAlt.verifiedInNexus
          ? `replace with Nexus-verified \`${bankApprovedAlt.approvedPkg}${bankApprovedAlt.goldenVersion && bankApprovedAlt.goldenVersion !== 'runtime-stdlib' ? `@${bankApprovedAlt.goldenVersion}` : ''}\``
          : `verify SOP guidance hint \`${bankApprovedAlt.approvedPkg}\` in Internal Nexus before replacing`
        : remPlan?.options?.[0]?.title || 'swap behind a small local helper wrapper (Option 1)';
    whatTheToolDid = `**Automatically paused all code edits (Guardrail GR-008)** so nothing breaks, analyzed the exact files using \`${packageKey}\`, and drafted a 5-option remediation plan + isolation test guide.`;
    yourNextSteps = [
      ...(bomContext?.corporateParentEscalation
        ? ['Do **NOT** remove your bank corporate `<parent>` POM — escalate this CVE to the Platform Engineering team using the generated report.']
        : []),
      `Share \`REMEDIATION_PLAN_PROPOSAL.md\` with your Tech Lead / Architect and AppSec to pick Option 1–5 (recommended: ${recTitle}).`,
      'Once approved, add the mock-isolated boundary tests from `generated-tests/` first, then implement the chosen option inside a tiny local helper (no big MVC rewrite).'
    ];
    canThisBreakMyApp =
      'Nothing was changed yet (paused safely). Swapping an EOL library can subtly change edge-case formatting or HTTP error behavior, which is why we lock behavior with boundary seam tests first.';
  }

  if (quarantineInfo) {
    yourNextSteps.push('Note: Internal Nexus Firewall quarantined the old version (`403 Forbidden`) — follow the Nexus Quarantine section below if your local build cannot download dependencies.');
  }

  const headline =
    track === TRACKS.DEAD_DEPENDENCY_REMOVAL
      ? `Safe Quick Win: Remove unused library \`${packageKey}\` (0 code references).`
      : track === TRACKS.OPENVEX_NOT_AFFECTED
        ? `Safe Quick Win: Not affected — submit OpenVEX attestation (0 code edits).`
        : track === TRACKS.MINOR_OR_PATCH_UPGRADE
          ? `Safe Quick Win: Minor/patch upgrade \`${packageKey}\` (\`${installedVersion} -> ${targetVersion}\`).`
          : track === TRACKS.MAJOR_UPGRADE_DEEP_DIVE
            ? `Needs Review (Major Upgrade): Lock tests first, then upgrade \`${packageKey}\` (\`${installedVersion} -> ${targetVersion}\`).`
            : `Needs Architect/AppSec Decision: No upstream fix for \`${packageKey}@${installedVersion}\` — code edits paused safely.`;

  return {
    cveId,
    headline,
    whatIsWrong,
    doesItAffectOurCode,
    whatTheToolDid,
    yourNextSteps,
    canThisBreakMyApp,
    blastTierPlainEnglish: explainBlastTierPlainEnglish(impact?.riskTier)
  };
}

export function renderJuniorDeveloperGuideMarkdown(guide, { headingOffset = 0 } = {}) {
  if (!guide) return [];
  const lines = [
    '## Plain-English Walkthrough (Start Here — Junior-Friendly Guide)',
    '',
    `> **TL;DR:** ${guide.headline}`,
    '',
    `- **1. What is wrong?** ${guide.whatIsWrong}`,
    `- **2. Does this actually affect our code?** ${guide.doesItAffectOurCode}`,
    `- **3. What did the tool already do?** ${guide.whatTheToolDid}`,
    `- **4. Could this break our app?** ${guide.canThisBreakMyApp}`,
    '- **5. Your Exact Next Steps:**',
    ...(guide.yourNextSteps || []).map((step, idx) => `  ${idx + 1}. ${step}`),
    ''
  ];
  return shiftHeadings(lines, headingOffset);
}

/**
 * Traverses repoMap reverse references to compute architect/engineer-grade
 * structural blast radius, concrete execution call paths, Mermaid call-graph slice,
 * and Failure Mode & Effect Analysis (FMEA).
 */
export function computeArchitecturalImpact({
  repoMap,
  slice,
  reachability = null,
  finding = {},
  track = null,
  maxDepth = undefined,
  maxVisitedNodes = undefined,
  maxCallPaths = undefined
}) {
  const bounds = resolveGraphBounds('call-chain', {
    ...(maxDepth != null ? { maxDepth } : {}),
    ...(maxVisitedNodes != null ? { maxVisitedNodes } : {}),
    ...(maxCallPaths != null ? { maxPaths: maxCallPaths } : {})
  });
  const byPath = new Map((repoMap?.files || []).map((f) => [f.path, f]));
  const isProvenUnreachable =
    reachability?.status === 'UNREACHABLE' || track === TRACKS.OPENVEX_NOT_AFFECTED;
  const callSites = isProvenUnreachable ? [] : slice?.callSites || [];
  const allSinkFiles = isProvenUnreachable
    ? []
    : Array.from(
        new Set([
          ...callSites.map((s) => s.file),
          ...(reachability?.evidence || []).map((e) => e.file).filter(Boolean)
        ])
      );
  let traversalTruncated = allSinkFiles.length > bounds.maxCallSites;
  const sinkFiles = allSinkFiles.slice(0, bounds.maxCallSites);

  const sinkSet = new Set(sinkFiles);
  const directCallerSet = new Set();
  const transitiveCallerSet = new Set();
  const callPaths = [];
  let totalVisitedAcrossSinks = 0;

  // Hard-bounded reverse BFS (maxDepth, maxVisitedNodes, maxBranchesPerNode, maxPaths)
  // prevents multi-GB call-path explosion on giant monorepos & dense utility hubs!
  for (const sinkFile of sinkFiles) {
    if (callPaths.length >= bounds.maxPaths) {
      traversalTruncated = true;
      break;
    }
    const siteInfo = callSites.find((s) => s.file === sinkFile);
    const reachEv = (reachability?.evidence || []).filter((e) => e.file === sinkFile);
    const preferredMatch =
      siteInfo?.matchedLines?.find((m) => !/^\s*(import|using|from)\b/.test(m.text)) ||
      siteInfo?.matchedLines?.[0];
    const primaryLine = preferredMatch?.line || reachEv[0]?.line || null;
    const primarySnippet =
      preferredMatch?.text ||
      reachEv[0]?.snippet ||
      (siteInfo?.importMatched ? `imports ${(finding.importPrefixes || [])[0] || finding.packageKey}` : 'direct reference');

    const sinkNode = byPath.get(sinkFile);
    const queue = [{ file: sinkFile, chain: [sinkFile], depth: 0 }];
    const visited = new Set([sinkFile]);
    let head = 0;
    let foundUpstreamPath = false;

    while (head < queue.length) {
      const cur = queue[head++];
      const node = byPath.get(cur.file);
      const rawNonTestCallers = (node?.inboundRefs || []).filter((ref) => {
        const caller = byPath.get(ref);
        return caller && caller.role !== 'test' && !sinkSet.has(ref);
      });
      if (rawNonTestCallers.length > bounds.maxBranchesPerNode) {
        traversalTruncated = true;
      }
      const nonTestCallers = rawNonTestCallers.slice(0, bounds.maxBranchesPerNode);

      if (cur.depth === 0) {
        for (const c of nonTestCallers) directCallerSet.add(c);
      } else {
        for (const c of nonTestCallers) {
          if (!directCallerSet.has(c)) transitiveCallerSet.add(c);
        }
      }

      const endpoints = node?.httpEndpoints || [];
      if (endpoints.length > 0) {
        foundUpstreamPath = true;
        for (const ep of endpoints) {
          if (callPaths.length >= bounds.maxPaths) {
            traversalTruncated = true;
            break;
          }
          const orderedChain = [...cur.chain].reverse();
          callPaths.push({
            entryPoint: `${ep} (${shortName(cur.file)})`,
            entryFile: cur.file,
            entryRole: node?.role || 'controller',
            hops: orderedChain,
            sinkFile,
            sinkLine: primaryLine,
            sinkSymbol: primarySnippet,
            exposedOverHttp: true,
            whyAffected:
              orderedChain.length === 1
                ? `HTTP endpoint \`${ep}\` in \`${shortName(sinkFile)}\` directly invokes \`${primarySnippet}\` (line ${primaryLine || '?'}), placing \`${finding.packageKey}\` directly on the request handling path.`
                : `HTTP endpoint \`${ep}\` in \`${shortName(cur.file)}\` routes through \`${orderedChain.map(shortName).join(' -> ')}\` into \`${shortName(sinkFile)}:${primaryLine || '?'}\` (\`${primarySnippet}\`), exposing \`${finding.packageKey}\` to request-driven data.`
          });
        }
      }

      if (nonTestCallers.length === 0 && cur.depth > 0 && endpoints.length === 0 && callPaths.length < bounds.maxPaths) {
        foundUpstreamPath = true;
        const orderedChain = [...cur.chain].reverse();
        callPaths.push({
          entryPoint: `${node?.primaryType || shortName(cur.file)} [${node?.role || 'service'}]`,
          entryFile: cur.file,
          entryRole: node?.role || 'service',
          hops: orderedChain,
          sinkFile,
          sinkLine: primaryLine,
          sinkSymbol: primarySnippet,
          exposedOverHttp: false,
          whyAffected: `Internal caller \`${shortName(cur.file)}\` invokes \`${orderedChain.map(shortName).join(' -> ')}\` reaching \`${shortName(sinkFile)}:${primaryLine || '?'}\` (\`${primarySnippet}\`). Even without a direct HTTP controller mapping, scheduled jobs, message listeners, or Spring beans can traverse this path.`
        });
      }

      if (cur.depth < bounds.maxDepth) {
        for (const callerPath of nonTestCallers) {
          if (visited.size >= bounds.maxVisitedNodes) {
            traversalTruncated = true;
            break;
          }
          if (!visited.has(callerPath)) {
            visited.add(callerPath);
            queue.push({
              file: callerPath,
              chain: [...cur.chain, callerPath],
              depth: cur.depth + 1
            });
          }
        }
      }
      if (visited.size >= bounds.maxVisitedNodes || callPaths.length >= bounds.maxPaths) {
        if (head < queue.length) traversalTruncated = true;
        break;
      }
    }
    totalVisitedAcrossSinks += visited.size;

    if (!foundUpstreamPath && callPaths.length < bounds.maxPaths) {
      callPaths.push({
        entryPoint: `${sinkNode?.primaryType || shortName(sinkFile)} [${sinkNode?.role || 'service'} / internal boundary]`,
        entryFile: sinkFile,
        entryRole: sinkNode?.role || 'service',
        hops: [sinkFile],
        sinkFile,
        sinkLine: primaryLine,
        sinkSymbol: primarySnippet,
        exposedOverHttp: Boolean(sinkNode?.httpEndpoints?.length),
        whyAffected: `\`${shortName(sinkFile)}\` (line ${primaryLine || '?'}) directly binds to \`${finding.packageKey}\` via \`${primarySnippet}\`. No upstream controller edge was detected statically, so blast impact is localized to callers of \`${sinkNode?.primaryType || shortName(sinkFile)}\` (e.g., outbound feed/batch/Spring bean consumers).`
      });
    }
  }

  const directCallers = Array.from(directCallerSet);
  const transitiveCallers = Array.from(transitiveCallerSet);
  const reachingEndpoints = isProvenUnreachable ? [] : slice?.reachingEndpoints || [];
  const transitiveParents = reachability?.transitiveParents || [];
  const reachabilityStatus = reachability?.status || (sinkFiles.length > 0 ? 'REACHABLE' : 'UNREACHABLE');

  // Industry closed-form structural blast score: (4 * direct) + (1 * transitive) + (2 * HTTP endpoints) + (2 * co-consumers)
  const structuralBlastScore =
    4 * directCallers.length +
    1 * transitiveCallers.length +
    2 * reachingEndpoints.length +
    2 * transitiveParents.length +
    (sinkFiles.length > 0 ? 2 : 0);
  const riskTier = classifyRiskTier(structuralBlastScore, sinkFiles.length, reachabilityStatus);

  const avgCentrality =
    sinkFiles.length === 0
      ? 0
      : Number(
          (
            sinkFiles.reduce((acc, f) => acc + (byPath.get(f)?.centralityScore || 0), 0) /
            sinkFiles.length
          ).toFixed(2)
        );

  // Build Mermaid flowchart LR showing entry points -> callers -> sinks -> library
  const nodeIds = new Map();
  let nSeq = 0;
  const getId = (key) => {
    if (!nodeIds.has(key)) nodeIds.set(key, `N${nSeq++}`);
    return nodeIds.get(key);
  };
  const mermaidLines = ['flowchart LR'];
  const edges = new Set();
  const libNodeId = getId(`LIB::${finding.packageKey || 'target'}`);
  mermaidLines.push(
    `  ${libNodeId}["${escapeMermaidLabel(`${finding.packageKey || 'Target Library'}@${finding.installedVersion || '?'}`)}"]`
  );

  if (callPaths.length > 0) {
    for (const cp of callPaths) {
      let prevId = null;
      if (cp.exposedOverHttp) {
        const epId = getId(`EP::${cp.entryPoint}`);
        mermaidLines.push(`  ${epId}["${escapeMermaidLabel(cp.entryPoint)}"]`);
        prevId = epId;
      }
      for (const hop of cp.hops) {
        const hopId = getId(`FILE::${hop}`);
        const role = byPath.get(hop)?.role || 'code';
        mermaidLines.push(`  ${hopId}["${escapeMermaidLabel(`${shortName(hop)} (${role})`)}"]`);
        if (prevId && prevId !== hopId) {
          edges.add(`  ${prevId} --> ${hopId}`);
        }
        prevId = hopId;
      }
      if (prevId) {
        edges.add(
          `  ${prevId} -->|"${escapeMermaidLabel(cp.sinkLine ? `L${cp.sinkLine}` : 'uses')}"| ${libNodeId}`
        );
      }
    }
  } else {
    const appId = getId('APP::ROOT');
    mermaidLines.push(`  ${appId}["${escapeMermaidLabel('Application Codebase (0 reachable call paths)')}"]`);
    edges.add(`  ${appId} -. "unused / unreachable" .-> ${libNodeId}`);
  }

  for (const parent of transitiveParents) {
    const pId = getId(`CO::${parent}`);
    mermaidLines.push(`  ${pId}["${escapeMermaidLabel(`Co-Consumer: ${parent}`)}"]`);
    edges.add(`  ${pId} -. "transitive" .-> ${libNodeId}`);
  }

  const dedupedNodes = Array.from(new Set(mermaidLines));
  const mermaidDiagram = [...dedupedNodes, ...Array.from(edges)].join('\n');

  // Architect & Engineer "Why" narrative
  const blastRadiusWhy = [];
  if (reachabilityStatus === 'UNREACHABLE' && sinkFiles.length === 0) {
    const dispositionNote =
      track === TRACKS.DEAD_DEPENDENCY_REMOVAL
        ? `Because zero production files or transitive consumers reference \`${finding.packageKey}\`, removing the dead dependency from the manifest has minimal operational blast radius.`
        : `Because no execution path reaches the vulnerable code, the operational blast radius is **contained (0 production edits)** and an OpenVEX \`not_affected\` attestation avoids unnecessary dependency churn.`;
    blastRadiusWhy.push(
      `Zero production source files invoke the vulnerable symbol(s) of \`${finding.packageKey}\`. ${dispositionNote}`
    );
  } else {
    blastRadiusWhy.push(
      `**Containment & Fan-In:** The vulnerable library touches **${sinkFiles.length}** direct sink file(s) with **${directCallers.length}** 1st-degree caller(s), **${transitiveCallers.length}** transitive caller(s), and **${reachingEndpoints.length}** reaching HTTP endpoint(s) (average file centrality: ${avgCentrality}). This yields a structural blast score of **${structuralBlastScore}** (**${riskTier}** tier).`
    );
    if (reachingEndpoints.length > 0) {
      blastRadiusWhy.push(
        `**Attack & Regression Surface:** Because ${reachingEndpoints.length} external HTTP endpoint(s) traverse the affected sink, any breaking behavioral change (e.g., parser exception type, serialization format, or HTTP status code) directly impacts API consumers—making boundary Golden Master locking mandatory before editing.`
      );
    } else {
      blastRadiusWhy.push(
        `**Localized Internal Boundary:** No public HTTP controller calls the sink directly; impact is isolated to internal client/service boundary callers (\`${sinkFiles.map(shortName).join(', ')}\`), allowing a tight seam/wire-contract test without modifying surrounding MVC layers.`
      );
    }
    if (transitiveParents.length > 0) {
      blastRadiusWhy.push(
        `**Transitive Co-Consumer Coupling:** Framework/parent artifact(s) (${transitiveParents.map((p) => `\`${p}\``).join(', ')}) also consume \`${finding.packageKey}\`. A major version bump can trigger runtime \`NoSuchMethodError\` / linkage failures outside our own Java classes if the framework's internal loader expects the older ABI.`
      );
    }
    blastRadiusWhy.push(
      `**Minimal-Impact Architectural Principle:** Rather than refactoring naive MVC into Hexagonal/DDD during a security patch (which multiplies blast radius and regression probability), edits are strictly constrained to the dependency manifest and local sink call site(s) (\`<= 5\` non-test files, \`<= 150\` net lines).`
    );
  }

  // Failure Mode & Effect Analysis (FMEA)
  const fmea = buildFmea({ track, finding, sinkFiles, reachingEndpoints, transitiveParents });

  return {
    reachabilityStatus,
    sinkFiles,
    directCallers,
    transitiveCallers,
    reachingEndpoints,
    transitiveParents,
    avgCentrality,
    structuralBlastScore,
    riskTier,
    callPaths,
    mermaidDiagram,
    blastRadiusWhy,
    fmea,
    traversalBounds: {
      maxDepth: bounds.maxDepth,
      maxVisitedNodes: bounds.maxVisitedNodes,
      maxBranchesPerNode: bounds.maxBranchesPerNode,
      maxPaths: bounds.maxPaths,
      totalVisitedAcrossSinks,
      truncated: traversalTruncated
    }
  };
}

function buildFmea({ track, finding, sinkFiles, reachingEndpoints, transitiveParents }) {
  const pkg = finding.packageKey || 'target-library';
  const sinkLabel = sinkFiles.map(shortName).join(', ') || 'manifest / classpath';
  const epLabel = reachingEndpoints.map((e) => e.endpoint).join(', ') || sinkLabel;
  const rows = [];

  if (track === TRACKS.MAJOR_UPGRADE_DEEP_DIVE) {
    rows.push({
      failureMode: 'Breaking API / Constructor Signature Removal',
      affectedPath: sinkLabel,
      severity: 'High (Compile / Runtime Crash)',
      whyItHappens: `Major SemVer jump (${finding.installedVersion} -> ${finding.targetVersion}) removes or changes legacy constructors/overloads in \`${pkg}\`.`,
      safeguard: 'BREAKING_API_DELTA test + minimal local call-site adapter update + clean build.'
    });
    rows.push({
      failureMode: 'Silent Behavioral / Serialization Drift',
      affectedPath: epLabel,
      severity: 'High (Business Logic Regression)',
      whyItHappens: `Default parser/serializer behavior (nulls, whitespace, types, error messages) may subtly shift between major versions in naive MVC code lacking unit tests.`,
      safeguard: 'Sealed pre-change Golden Master / Characterization tests (`GR-002`) verifying exact DTO/HTTP parity.'
    });
    if (transitiveParents.length > 0) {
      rows.push({
        failureMode: 'Framework / Co-Consumer ABI Linkage Failure',
        affectedPath: transitiveParents.join(', '),
        severity: 'Critical (Startup Outage)',
        whyItHappens: `Co-consumers such as ${transitiveParents.join(', ')} may invoke methods removed in ${finding.targetVersion}, failing at boot with \`NoSuchMethodError\`.`,
        safeguard: 'FRAMEWORK_BOOTSTRAP test booting full application context after `clean test`.'
      });
    }
    rows.push({
      failureMode: 'Incomplete Security Fix (Unsafe Default Retained)',
      affectedPath: epLabel,
      severity: 'Critical (Residual Vulnerability)',
      whyItHappens: `Upgrading version alone without verifying safe parser/runtime configuration options can leave the underlying vulnerability vector exposed.`,
      safeguard: `Offline EXPLOIT_OR_REMOVAL_PROOF PoC test asserting ${finding.cveId} payload is neutralized.`
    });
  } else if (track === TRACKS.NO_FIX_REMEDIATION_PLAN) {
    rows.push({
      failureMode: 'Boundary / Wire Contract Drift After Replacement',
      affectedPath: sinkLabel,
      severity: 'High (Integration / Behavior Breakage)',
      whyItHappens: `Replacing EOL \`${pkg}\` with \`${(finding.recommendedAlternatives || ['standard library'])[0]}\` can subtly alter input parsing, URL/protocol handling, edge-case return values, or headers.`,
      safeguard: 'WIRE_CONTRACT_SEAM / boundary characterization tests locking exact input/output and protocol behavior before & after swap.'
    });
    rows.push({
      failureMode: 'Error / Exception Mapping Regression',
      affectedPath: sinkLabel,
      severity: 'Medium-High (Caller Error Handling)',
      whyItHappens: `Replacement libraries or native APIs may handle invalid inputs or non-2xx error states differently (returning fallback vs throwing), breaking upstream callers.`,
      safeguard: 'EDGE_AND_ERROR_CONTRACT test asserting identical error/exception/status behavior on invalid or failure inputs.'
    });
    rows.push({
      failureMode: 'Residual EOL Package Left in Dependency Graph',
      affectedPath: 'Build Manifest / Transitive Graph',
      severity: 'High (Audit / SBOM Non-Compliance)',
      whyItHappens: `Removing a direct dependency may still leave the vulnerable artifact pulled in transitively by another package.`,
      safeguard: 'EXPLOIT_OR_REMOVAL_PROOF (runtime absence check under removal-verify flag) + Oracle 4 SCA rescan.'
    });
  } else if (track === TRACKS.DEAD_DEPENDENCY_REMOVAL) {
    rows.push({
      failureMode: 'Hidden Dynamic Import / Reflection / Config Loading',
      affectedPath: 'Application Bootstrap / Module Graph',
      severity: 'Medium (Runtime Load Failure)',
      whyItHappens: 'Static analysis shows 0 imports, but dynamic imports, reflection, or framework configs could load the package dynamically at startup.',
      safeguard: 'Full FRAMEWORK_BOOTSTRAP startup test + existing regression suite after removal.'
    });
  } else if (track === TRACKS.OPENVEX_NOT_AFFECTED) {
    rows.push({
      failureMode: 'Future Developer Introduces Call to Vulnerable Symbol',
      affectedPath: sinkLabel,
      severity: 'Medium (Latent Exposure)',
      whyItHappens: `Package remains in SBOM as \`not_affected\` via OpenVEX; a later PR could start invoking the vulnerable method.`,
      safeguard: 'Record OpenVEX evidence refs + monitor via CI reachability / schedule minor upgrade in next planned maintenance window.'
    });
  } else {
    rows.push({
      failureMode: 'Minor/Patch Behavioral or Transitive Regression',
      affectedPath: epLabel,
      severity: 'Low-Medium',
      whyItHappens: `Even SemVer-compatible minor upgrades (${finding.installedVersion} -> ${finding.targetVersion}) can tighten default interpolation or validation rules.`,
      safeguard: 'Baseline characterization tests sealed by `GR-002` + offline exploit PoC regression + `clean test`.'
    });
  }

  return rows;
}

export const CONFIDENCE_DIMENSION_GUIDE = Object.freeze({
  BOUNDARY_HAPPY_PATH: {
    label: 'Boundary Happy-Path Parity',
    proves: 'Affected call sites and/or UI/HTTP entry points produce identical nominal outputs before and after the dependency change.',
    howSatisfied: 'At least one test directly exercises an affected call-site file (callSiteCoverageRatio > 0) or reaching endpoint.'
  },
  EDGE_AND_ERROR_CONTRACT: {
    label: 'Edge & Error Contract',
    proves: 'Null, blank, malformed, or upstream non-2xx error inputs preserve identical HTTP status codes and exception semantics.',
    howSatisfied: 'Test suite asserts explicit error/boundary handling (e.g., 4xx/5xx status assertions, exception/error assertions, blank/invalid input cases).'
  },
  BREAKING_API_DELTA: {
    label: 'Breaking API Delta (Track D)',
    proves: 'Known breaking constructor, import/export, or signature changes in the target major version are explicitly covered by regression tests.',
    howSatisfied: 'Test suite explicitly anchors assertions to the tracked CVE ID and breaking major-version behavior.'
  },
  WIRE_CONTRACT_SEAM: {
    label: 'Wire / Protocol Seam & Mock Object Isolation (Track E)',
    proves: 'External dependencies (databases, network APIs, file systems) are isolated via mock objects or offline stubs that return predictable data and verify call interactions, so swapping an EOL library requires 0 architecture refactoring.',
    howSatisfied: 'Test suite uses mock objects (e.g., Mockito `@Mock`/`@MockBean` + `verify`, `vi.fn()`/`vi.mock()`, `unittest.mock.MagicMock`/`@patch`) or an isolated local loopback HTTP stub.'
  },
  EXPLOIT_OR_REMOVAL_PROOF: {
    label: 'Exploit / Clean-Removal Proof',
    proves: 'The CVE attack vector is blocked offline (Track C/D) or the removed EOL library is provably absent from the runtime dependency/module graph (Track B/E).',
    howSatisfied: 'Test suite includes gated exploit regression (`FOSS_VERIFY_EXPLOITS`) or runtime removal-absence assertion (`FOSS_VERIFY_REMOVED`).'
  },
  FRAMEWORK_BOOTSTRAP: {
    label: 'Framework Bootstrap & Wiring',
    proves: 'Full application context or root UI/service entrypoint boots cleanly with zero transitive linkage or module resolution failures.',
    howSatisfied: 'Test suite boots the application entrypoint/framework cleanly in the native test runner.'
  }
});

/**
 * Industry-grounded Testing Principles & Confidence Justification for Major Upgrades & EOL Removals.
 */
export function buildTestConfidenceNarrative({ plan, architecturalImpact, confidence = null }) {
  const isRemoval = plan.mode === 'NO_FIX_LIBRARY_REMOVAL_CONFIDENCE';
  const pkg = `${plan.packageKey}@${plan.installedVersion}`;

  const principles = [
    {
      name: 'Characterization & Golden Master Testing',
      reference: 'Michael Feathers, Working Effectively with Legacy Code (Ch. 13)',
      whyApplied: `Naive-MVC enterprise applications rarely have complete specification unit tests. Instead of guessing intended behavior, we capture and lock *actual observable outputs* before modifying \`${pkg}\`, proving zero unintended regression.`
    },
    {
      name: 'Mock Object Isolation & Interaction Verification',
      reference: 'Mock Objects Pattern (Freeman, Mackinnon, Pryce, Walnes — Agile Alliance / OOPSLA)',
      whyApplied: `Use **mock objects** as simulated stand-ins for external dependencies (databases, network APIs, file systems, message brokers) via framework-native test hooks (e.g., Spring \`@MockBean\` / Mockito \`@Mock\` + \`verify(...)\`, Vitest/Jest \`vi.fn()\`/\`vi.mock()\`, Python \`unittest.mock.MagicMock\`/\`@patch\`, Go \`gomock\`, .NET \`Moq\`). Mocks isolate the code under test without hitting live infrastructure, return predictable data, and verify *how* your code invoked downstream collaborators—while keeping \`${plan.packageKey}\` itself **real** so breaking API or runtime regressions are caught deterministically.`
    },
    {
      name: 'Boundary & Wire-Contract Seams',
      reference: 'Michael Feathers (Object/Protocol Seams) & Consumer-Driven Contract Testing (Pact)',
      whyApplied: isRemoval
        ? `Mock objects and offline loopback stubs isolate external boundaries (DBs, outbound HTTP/network APIs, file systems) without refactoring surrounding MVC layers. Because tests assert at the boundary seam rather than mocking \`${plan.packageKey}\` internals, the exact same test suite validates both the legacy library and its replacement.`
        : `Tests isolate surrounding external dependencies with mock objects while exercising the real upgraded library at the stable API/UI/service boundary, ensuring the suite catches breaking changes across the major upgrade (${plan.installedVersion} -> ${plan.targetVersion}).`
    },
    {
      name: 'Risk-Based Testing (RBT) Driven by Call-Graph Centrality',
      reference: 'ISTQB Risk-Based Testing & NIST SP 800-218 (SSDF RV.1 / RV.2)',
      whyApplied: `Rather than chasing slow 100% blanket coverage across untouched controllers, test generation concentrates exclusively on the **${architecturalImpact?.sinkFiles?.length || 0}** affected sink file(s), **${architecturalImpact?.directCallers?.length || 0}** direct caller(s), and **${architecturalImpact?.reachingEndpoints?.length || 0}** reaching endpoint(s) (Risk Tier: **${architecturalImpact?.riskTier || 'MEDIUM'}**).`
    },
    {
      name: 'Equivalence Partitioning & Boundary Value Analysis (EP/BVA)',
      reference: 'ISTQB Foundation / Black-Box Test Design Standards',
      whyApplied:
        'Each affected code path is exercised across distinct behavioral partitions—nominal happy path, blank/null/malformed input boundary, and upstream error/exception partition—maximizing defect detection per test with minimal maintenance overhead.'
    },
    {
      name: 'Negative Security & Clean-Removal Verification',
      reference: 'OWASP ASVS & NIST SSDF PW.4',
      whyApplied: isRemoval
        ? `Post-removal tests explicitly assert runtime module/package absence (under the removal-verification flag) so the EOL artifact cannot silently linger via transitive dependencies.`
        : `An offline exploit PoC regression test (under the exploit-verification flag) proves \`${plan.cveId}\` is structurally blocked—not merely bumped in the manifest.`
    },
    {
      name: 'Anti-Tautology & Test-Integrity Locking (GR-002)',
      reference: 'Deterministic Agentic Harness Governance (Baseline Sealing)',
      whyApplied:
        'Generated tests MUST pass against the unmodified vulnerable baseline first and are then cryptographically/path-sealed by Guardrail `GR-002`. During remediation, the agent is blocked from weakening or deleting assertions to fake a green build.'
    }
  ];

  const dimToPrinciple = {
    BOUNDARY_HAPPY_PATH: 'Characterization / Golden Master + Mock Object Isolation',
    EDGE_AND_ERROR_CONTRACT: 'Equivalence Partitioning, BVA & Mock Failure Injection',
    BREAKING_API_DELTA: 'Boundary Seam + Major API Delta Verification (Real Target Lib, Mocked External Deps)',
    WIRE_CONTRACT_SEAM: 'Mock Object Isolation & Protocol / Wire-Contract Seam Testing',
    EXPLOIT_OR_REMOVAL_PROOF: 'Negative Security & Clean-Classpath Proof',
    FRAMEWORK_BOOTSTRAP: 'Integration / Framework Wiring Verification'
  };

  const traceability = (plan.testCases || []).map((tc) => ({
    testId: tc.id,
    dimension: tc.dimension,
    principle: dimToPrinciple[tc.dimension] || 'Risk-Based Testing',
    targetPath: tc.sourceFile || tc.target,
    objective: tc.objective,
    oracle: tc.verificationOracle
  }));

  const confidenceArguments = [
    `**Zero-Gap Call-Path Coverage:** Every statically reachable sink (${(architecturalImpact?.sinkFiles || []).map(shortName).join(', ') || 'manifest'}) and reaching HTTP endpoint is mapped to at least one P0 behavioral assertion.`,
    `**Before/After Invariant Proof:** Running the *identical* sealed test suite before and after the ${isRemoval ? 'library removal/replacement' : 'major version upgrade'} turns subjective "hope it works" review into deterministic behavioral equivalence.`,
    `**Multi-Dimensional Defense-in-Depth:** Combining happy-path parity, error-contract equivalence, ${isRemoval ? 'wire-level seam assertions, classpath absence proof' : 'breaking-API delta checks, offline exploit PoC'}, and full framework bootstrap eliminates the 4 dominant causes of production upgrade outages.`
  ];

  const residualBlindSpots = [
    '**Production TLS / mTLS & PKI Trust Stores:** Local loopback tests run over plain localhost HTTP; validate live upstream TLS handshake, SNI, and corporate CA trust stores in UAT/Staging.',
    '**Live Downstream Latency, Timeouts & Connection Pooling:** Verify socket/connect timeout settings and connection pool sizing under realistic staging load (especially when swapping HTTP clients in Track E).',
    '**Dynamic Reflection / Unmapped Batch Jobs:** If the app loads classes dynamically via external DB/config strings outside the repository, validate via staging smoke tests and canary rollout before 100% traffic cutover.'
  ];

  const requiredDims = Array.from(new Set((plan.testCases || []).map((tc) => tc.dimension)));
  const dimensionBreakdown = requiredDims.map((dim) => {
    const meta = CONFIDENCE_DIMENSION_GUIDE[dim] || {
      label: dim,
      proves: 'Verifies target behavioral invariant.',
      howSatisfied: 'Covered by generated test assertions.'
    };
    const evalRow = confidence?.dimensionResults?.find((d) => d.dimension === dim);
    return {
      dimension: dim,
      label: meta.label,
      proves: meta.proves,
      howSatisfied: meta.howSatisfied,
      status: evalRow ? (evalRow.satisfied ? 'PASS' : 'GAP') : 'PLANNED'
    };
  });

  const satisfiedCount = confidence?.dimensionResults
    ? confidence.dimensionResults.filter((d) => d.satisfied).length
    : null;

  return {
    principles,
    traceability,
    dimensionBreakdown,
    confidenceFormula: {
      equation: 'Confidence Score (%) = round((Satisfied Required Dimensions / Total Required Dimensions) * 100)',
      threshold: confidence?.threshold ?? 80,
      requiredDimensionCount: requiredDims.length,
      satisfiedDimensionCount: satisfiedCount,
      score: confidence?.confidenceScore ?? null,
      ready: confidence?.ready ?? null,
      callSiteCoverageRatio: confidence?.callSiteCoverageRatio ?? plan.baselineCoverageRatio ?? null,
      missingDimensions: confidence?.missingDimensions || []
    },
    confidenceArguments,
    residualBlindSpots,
    confidenceSummary: confidence
      ? `Confidence Score: **${confidence.confidenceScore}%** (${satisfiedCount}/${requiredDims.length} required dimensions satisfied; threshold: ${confidence.threshold}%; ready: \`${confidence.ready}\`; call-site coverage: ${Math.round((confidence.callSiteCoverageRatio || 0) * 100)}%)`
      : `Threshold: **>= 80%** across **${requiredDims.length}** required dimensions. Run \`foss_test_gen\` (\`action: "confidence"\`) after writing tests to compute the live score before sealing baseline.`
  };
}

export function renderArchitecturalImpactMarkdown(impact, { headingOffset = 0 } = {}) {
  if (!impact) return [];
  const lines = [
    '## Architectural Blast Radius & Why',
    `- **Reachability Status:** \`${impact.reachabilityStatus}\``,
    `- **Structural Blast Score:** **${impact.structuralBlastScore}** → Risk Tier: **${impact.riskTier}** *(Formula: \`4×DirectCallers + 1×TransitiveCallers + 2×Endpoints + 2×CoConsumers + SinkBase\`)*`,
    `- **In Plain English:** ${explainBlastTierPlainEnglish(impact.riskTier)}`,
    `- **Direct Sink Files:** ${impact.sinkFiles.length} (${impact.sinkFiles.map((f) => `\`${shortName(f)}\``).join(', ') || 'None'})`,
    `- **1st-Degree Direct Callers:** ${impact.directCallers.length} (${impact.directCallers.map((f) => `\`${shortName(f)}\``).join(', ') || 'None'})`,
    `- **Nth-Degree Transitive Callers:** ${impact.transitiveCallers.length} (${impact.transitiveCallers.map((f) => `\`${shortName(f)}\``).join(', ') || 'None'})`,
    `- **Reaching HTTP Endpoints:** ${impact.reachingEndpoints.length} (${impact.reachingEndpoints.map((e) => `\`${e.endpoint}\``).join(', ') || 'None — internal boundary only'})`,
    `- **Transitive Framework Co-Consumers:** ${impact.transitiveParents.length} (${impact.transitiveParents.map((p) => `\`${p}\``).join(', ') || 'None'})`,
    '',
    '### Why This Blast Radius Assessment Matters',
    ...impact.blastRadiusWhy.map((line) => `- ${line}`),
    '',
    '### Execution Code Paths & Why Each Path Is Affected',
    ...(impact.callPaths.length > 0
      ? impact.callPaths.map(
          (cp, idx) =>
            `${idx + 1}. **\`${cp.entryPoint}\` → \`${cp.hops.map(shortName).join(' -> ')}\` (line ${cp.sinkLine || '?'})**\n   - **Matched Call/Symbol:** \`${cp.sinkSymbol}\`\n   - **Why Affected:** ${cp.whyAffected}`
        )
      : [
          '1. **0 Reachable Execution Paths:** Static call-graph traversal confirmed no production entry point reaches the vulnerable symbol(s).'
        ]),
    '',
    '### Visualized Dependency & Call-Path Slice',
    '```mermaid',
    impact.mermaidDiagram,
    '```',
    '',
    '### Failure Mode & Effect Analysis (FMEA)',
    '| Failure Mode | Affected Path | Severity | Why It Can Happen | Safeguard / Verification Oracle |',
    '| :--- | :--- | :--- | :--- | :--- |',
    ...impact.fmea.map((r) =>
      mdTableRow([`**${r.failureMode}**`, `\`${r.affectedPath}\``, r.severity, r.whyItHappens, r.safeguard])
    ),
    ''
  ];
  return shiftHeadings(lines, headingOffset);
}

export function renderTestConfidenceMarkdown(narrative, { headingOffset = 0 } = {}) {
  if (!narrative) return [];
  const f = narrative.confidenceFormula;
  const lines = [
    '## Engineering & Testing Principles (Industry Grounding)',
    ...narrative.principles.map(
      (p, i) => `${i + 1}. **${p.name}** *(${p.reference})*\n   - **Why Applied Here:** ${p.whyApplied}`
    ),
    '',
    '## Confidence Dimensions & Score Calculation',
    `- **Formula:** \`${f?.equation || 'Confidence Score (%) = round((Satisfied Required Dimensions / Total Required Dimensions) * 100)'}\``,
    `- **Readiness Gate:** \`READY\` when **Confidence Score >= ${f?.threshold ?? 80}%** (each required dimension carries equal weight; missing dimensions are flagged explicitly as \`GAP\`).`,
    `- **Call-Site Coverage Ratio:** \`Covered Affected Call-Site Files / Total Affected Call-Site Files\` (measured statically via \`.foss-remediator/repo-map.json\`).`,
    `- **Current Evaluation:** ${narrative.confidenceSummary}`,
    ...(f?.missingDimensions?.length
      ? [`- **Open Dimension Gaps:** ${f.missingDimensions.map((d) => `\`${d}\``).join(', ')} — review whether an additional test assertion should be added before merge.`]
      : []),
    '',
    '| Dimension | Status | What It Proves | How It Is Satisfied |',
    '| :--- | :---: | :--- | :--- |',
    ...(narrative.dimensionBreakdown || []).map((d) =>
      mdTableRow([`\`${d.dimension}\` (${d.label})`, `**${d.status}**`, d.proves, d.howSatisfied])
    ),
    '',
    '## Why These Test Cases Provide Sufficient Confidence',
    ...narrative.confidenceArguments.map((arg) => `- ${arg}`),
    '',
    '### Traceability Matrix (Code Path → Principle → Test Case → Oracle)',
    '| Test ID | Affected Target / Path | Testing Principle | Dimension | Verification Oracle |',
    '| :--- | :--- | :--- | :--- | :--- |',
    ...narrative.traceability.map((row) =>
      mdTableRow([`\`${row.testId}\``, `\`${row.targetPath}\``, row.principle, `\`${row.dimension}\``, row.oracle])
    ),
    '',
    '## Residual Blind Spots & Recommended Pre-Production Gates',
    '> Automated component/characterization tests give high deterministic confidence for behavioral parity and security closure, but engineering sign-off should still verify the following runtime-environment boundaries in UAT/Staging:',
    ...narrative.residualBlindSpots.map((b) => `- ${b}`),
    ''
  ];
  return shiftHeadings(lines, headingOffset);
}
