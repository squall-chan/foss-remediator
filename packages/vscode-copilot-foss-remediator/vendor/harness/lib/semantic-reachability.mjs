import fs from 'node:fs';
import path from 'node:path';
import { normalizeMarkdown } from './markdown-lint.mjs';
import { atomicWriteFileSync } from './perf-cache.mjs';
import { queryDependencySlice } from './repo-map.mjs';
import { queryMethodParamContext } from './code-graph-sqlite.mjs';
import { getStateDir, normalizeRelPath, TRACKS } from './state-machine.mjs';

export const SEMANTIC_VERDICTS = Object.freeze({
  CONFIRMED_EXPLOITABLE: 'CONFIRMED_EXPLOITABLE',
  LIKELY_NOT_EXPLOITABLE_MITIGATED: 'LIKELY_NOT_EXPLOITABLE_MITIGATED',
  SAFE_SIBLING_API_ONLY: 'SAFE_SIBLING_API_ONLY',
  INCONCLUSIVE_KEEP_FAIL_CLOSED: 'INCONCLUSIVE_KEEP_FAIL_CLOSED'
});

function normalizeSnippetWhitespace(s) {
  return String(s || '')
    .replace(/\r\n/g, '\n')
    .replace(/[ \t]+/g, ' ')
    .trim();
}

/**
 * Deterministic provenance sensor: confirms that a cited `exactQuote` literally exists verbatim
 * inside the specified repository source file (blocking path traversal and hallucinated code quotes).
 */
export function verifyExactCodeQuoteInRepo(repoDir, relFile, exactQuote) {
  const normRel = normalizeRelPath(relFile || '');
  const quote = normalizeSnippetWhitespace(exactQuote);
  if (!normRel || normRel.startsWith('..') || path.isAbsolute(relFile || '') || quote.length < 8) {
    return { valid: false, reason: 'Citation file path invalid or exactQuote shorter than 8 characters.' };
  }
  const abs = path.resolve(repoDir, normRel);
  const absRoot = path.resolve(repoDir);
  if (!abs.startsWith(absRoot + path.sep) && abs !== absRoot) {
    return { valid: false, reason: `Path traversal blocked: ${relFile}` };
  }
  if (!fs.existsSync(abs) || !fs.statSync(abs).isFile()) {
    return { valid: false, reason: `Cited file does not exist in repo: ${normRel}` };
  }
  const fileNorm = normalizeSnippetWhitespace(fs.readFileSync(abs, 'utf8'));
  if (!fileNorm.includes(quote)) {
    return {
      valid: false,
      reason: `exactQuote not found verbatim in ${normRel} (rejected to prevent hallucinated reachability claims).`
    };
  }
  return { valid: true, file: normRel };
}

/**
 * Selective Trigger Gate (Layer 3.5):
 * Invokes semantic taint/reachability reasoning ONLY on ambiguous fail-closed findings
 * (`POTENTIALLY_REACHABLE` or indirect-wrapper `REACHABLE`) for Track D, Track E, or HIGH/CRITICAL/KEV Track C.
 * Keeps clear `UNREACHABLE`, dead dependencies, and routine low-risk bumps at 0 LLM tokens!
 */
export function shouldRunSemanticReachability({ track, reachability, finding } = {}) {
  const status = String(reachability?.status || '').toUpperCase();
  if (status === 'UNREACHABLE' || status === 'DEAD_DEPENDENCY') {
    return { needed: false, reason: 'ALREADY_CLEAR_COMPUTATIONALLY' };
  }
  if (track === TRACKS.OPENVEX_NOT_AFFECTED || track === TRACKS.DEAD_DEPENDENCY_REMOVAL) {
    return { needed: false, reason: 'QUICK_WIN_NO_AMBIGUITY' };
  }
  const isAmbiguous =
    status === 'POTENTIALLY_REACHABLE' ||
    Boolean(reachability?.indirectWrappers?.length) ||
    Boolean(reachability?.failClosedReasons?.length);
  const sev = String(finding?.severity || '').toUpperCase();
  const isHighScrutiny =
    track === TRACKS.MAJOR_UPGRADE_DEEP_DIVE ||
    track === TRACKS.NO_FIX_REMEDIATION_PLAN ||
    Boolean(finding?.kev) ||
    sev === 'CRITICAL' ||
    sev === 'HIGH';

  if (isHighScrutiny && (isAmbiguous || status === 'REACHABLE')) {
    return { needed: true, reason: isAmbiguous ? 'AMBIGUOUS_FAIL_CLOSED_HIGH_SCRUTINY' : 'CONFIRM_ATTACK_PATH_FOR_TEST_SYNTHESIS' };
  }
  return { needed: false, reason: 'LOW_RISK_SKIP_ZERO_TOKEN' };
}

/**
 * Assembles the bounded Layer 3.5 Computational Reachability Triage Packet (`<= 1,500` tokens):
 * exact `Controller -> Service -> Sink` source excerpts + CVE/CWE preconditions + strict safety rules.
 */
export function buildReachabilityTriagePacket({
  repoDir,
  repoMap,
  ecosystem = null,
  finding,
  reachability,
  ontologySafety = null,
  maxTokens = 1500
} = {}) {
  const slice = queryDependencySlice(repoMap, {
    repoDir,
    importPrefixes: finding?.importPrefixes || [],
    symbolPatterns: finding?.vulnerableSymbols || [],
    maxTokens
  });

  const targetFiles = Array.from(
    new Set([
      ...(slice.reachingEndpoints || []).map((e) => e.file).filter(Boolean),
      ...(slice.callSites || []).map((s) => s.file).filter(Boolean),
      ...(reachability?.evidence || []).map((e) => e.file).filter(Boolean)
    ])
  ).slice(0, 5);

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

  const codeSlices = [];
  if (methodParamCtx?.callSiteGraph?.length > 0) {
    for (const site of methodParamCtx.callSiteGraph.slice(0, 5)) {
      codeSlices.push({
        file: normalizeRelPath(site.file),
        line: site.line,
        enclosingMethod: site.enclosingMethod?.signature || site.enclosingMethod?.fqcn || null,
        libraryCall: `${site.invocation?.libraryClass}.${site.invocation?.libraryMethod}`,
        args: site.invocation?.args || [],
        returnBinding: site.invocation?.returnBinding || null,
        returnUsage: site.invocation?.returnUsage || {},
        snippet: String(site.enclosingMethod?.body || site.invocation?.exactCallText || '').slice(0, 1600)
      });
    }
  } else if (Array.isArray(slice?.snippets) && slice.snippets.length > 0) {
    for (const sn of slice.snippets.slice(0, 5)) {
      codeSlices.push({
        file: normalizeRelPath(sn.file),
        line: sn.startLine || 1,
        snippet: String(sn.body || '').slice(0, 1400)
      });
    }
  } else {
    for (const rel of targetFiles) {
      const abs = path.join(repoDir, rel);
      if (!fs.existsSync(abs) || !fs.statSync(abs).isFile()) continue;
      const raw = fs.readFileSync(abs, 'utf8');
      codeSlices.push({
        file: normalizeRelPath(rel),
        snippet: raw.slice(0, 1200)
      });
    }
  }

  // 3-Zone Static-Prefix-First KV-Cache Layout (Wave 3 B-OPT)
  const compactPromptDigest = [
    `[LAYER 3.5 SEMANTIC REACHABILITY TRIAGE — STATIC PREFIX]`,
    `Role: AppSec semantic reachability verifier.`,
    `Task: Trace whether untrusted/external input reaches the vulnerable symbol or whether safe sibling APIs / inline mitigations neutralize it.`,
    `Allowed Verdicts: ${Object.values(SEMANTIC_VERDICTS).join(' | ')}`,
    `Hard Rules: Every claim MUST cite verbatim \`exactQuote\` from files below; NEVER auto-close as OpenVEX (AppSec sign-off mandatory).`,
    `--- SHARED CVE & LIBRARY CONTEXT ---`,
    `CVE: ${finding?.cveId || 'UNKNOWN'} | Package: ${finding?.packageKey || 'unknown'}@${finding?.installedVersion || '?'}`,
    `Vulnerable Symbols: ${(finding?.vulnerableSymbols || []).join(', ') || 'check CVE advisory'}`,
    ...(ontologySafety?.weaknessClass ? [`Ontology Weakness: ${ontologySafety.weaknessClass}`] : []),
    `--- VOLATILE REPO CALL-SITE CONTEXT ---`,
    `Computational Reachability Status: ${reachability?.status || 'POTENTIALLY_REACHABLE'}`,
    `Reaching Endpoints: ${(slice.reachingEndpoints || []).slice(0, 4).map((e) => `${e.endpoint} (${e.file})`).join('; ') || 'none detected'}`,
    `Files in Scope: ${codeSlices.map((c) => c.file).join(', ') || 'none'}`
  ].join('\n');

  const packet = {
    schemaVersion: '1.0',
    generatedAt: new Date().toISOString(),
    cveId: finding?.cveId || null,
    ecosystem,
    packageKey: finding?.packageKey || null,
    installedVersion: finding?.installedVersion || null,
    cweId: finding?.iqDetail?.cwe || finding?.cweId || null,
    vulnerableSymbols: finding?.vulnerableSymbols || [],
    computationalReachability: {
      status: reachability?.status || 'POTENTIALLY_REACHABLE',
      failClosedReasons: reachability?.failClosedReasons || [],
      evidenceCount: (reachability?.evidence || []).length
    },
    ontologySafety: ontologySafety || null,
    reachingEndpoints: slice.reachingEndpoints || [],
    codeSlices,
    allowedVerdicts: Object.values(SEMANTIC_VERDICTS),
    safetyInvariant: 'NEVER_AUTO_CLOSE_INFERENTIAL_VEX: mitigation verdicts emit draft AppSec VEX for human approval only.',
    compactPromptDigest
  };

  try {
    const outPath = path.join(getStateDir(repoDir), 'evidence', finding.cveId, 'REACHABILITY_TRIAGE_PACKET.json');
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    atomicWriteFileSync(outPath, JSON.stringify(packet, null, 2) + '\n');
    packet.packetPath = outPath;
  } catch {
    packet.packetPath = null;
  }

  return packet;
}

/**
 * Deterministic Computational Verification Sensor for Layer 3.5 Semantic Exploitability Dossiers:
 *   1. Validates verdict enum.
 *   2. Verifies EVERY cited `{ file, exactQuote }` verbatim against the actual file on disk!
 *   3. Enforces Hard Banking Safety Rule: `autoClosePermitted` is ALWAYS `false` (human AppSec sign-off required
 *      for any non-exploitable / mitigated conclusion).
 */
export function verifySemanticExploitabilityDossier({ repoDir, dossier, packet = null } = {}) {
  const violations = [];
  if (!dossier || typeof dossier !== 'object') {
    return { verified: false, autoClosePermitted: false, violations: ['Dossier must be a JSON object.'] };
  }

  const verdict = String(dossier.verdict || '').trim();
  if (!Object.values(SEMANTIC_VERDICTS).includes(verdict)) {
    violations.push(`Invalid verdict "${verdict}". Allowed: ${Object.values(SEMANTIC_VERDICTS).join(', ')}`);
  }

  const citations = Array.isArray(dossier.evidenceCitations) ? dossier.evidenceCitations : [];
  if (verdict !== SEMANTIC_VERDICTS.INCONCLUSIVE_KEEP_FAIL_CLOSED && citations.length === 0) {
    violations.push('Non-inconclusive semantic reachability verdict requires >= 1 verbatim evidenceCitation { file, exactQuote }.');
  }

  const verifiedCitations = [];
  for (const c of citations) {
    const check = verifyExactCodeQuoteInRepo(repoDir, c?.file, c?.exactQuote);
    if (!check.valid) {
      violations.push(check.reason);
    } else {
      verifiedCitations.push({
        file: check.file,
        line: c.line || null,
        exactQuote: c.exactQuote,
        note: c.note || null
      });
    }
  }

  if (verdict === SEMANTIC_VERDICTS.CONFIRMED_EXPLOITABLE) {
    if (!dossier.attackPath?.sinkCall) {
      violations.push('CONFIRMED_EXPLOITABLE verdict requires attackPath.sinkCall grounded in code.');
    }
  }

  const isMitigatedOrSafe =
    verdict === SEMANTIC_VERDICTS.LIKELY_NOT_EXPLOITABLE_MITIGATED ||
    verdict === SEMANTIC_VERDICTS.SAFE_SIBLING_API_ONLY;

  const draftAppSecVex =
    isMitigatedOrSafe && violations.length === 0
      ? {
          status: 'draft_pending_appsec_signoff',
          autoClosePermitted: false,
          requiresAppSecSignOff: true,
          proposedJustification:
            verdict === SEMANTIC_VERDICTS.SAFE_SIBLING_API_ONLY
              ? 'vulnerable_code_not_in_execute_path'
              : 'inline_mitigations_already_exist',
          cveId: packet?.cveId || dossier.cveId || null,
          summary: dossier.summary || 'Proposed mitigation/non-exploitability based on verbatim-verified code flow.',
          verifiedCitations
        }
      : null;

  return {
    verified: violations.length === 0,
    verdict,
    // HARD BANKING INVARIANT: Inferential reasoning can NEVER silently auto-close a CVE as OpenVEX!
    autoClosePermitted: false,
    requiresAppSecSignOff: isMitigatedOrSafe,
    verifiedCitations,
    attackPath: verdict === SEMANTIC_VERDICTS.CONFIRMED_EXPLOITABLE ? dossier.attackPath || null : null,
    draftAppSecVex,
    summary: dossier.summary || '',
    violations
  };
}

/**
 * Executes Layer 3.5 Evidence-Cited Semantic Reachability & Exploitability Triage:
 *   - Skips at 0 tokens if already clear computationally.
 *   - Builds `REACHABILITY_TRIAGE_PACKET.json`.
 *   - If `reasonerCallback` is provided, runs bounded inference -> verifies every code quote verbatim ->
 *     persists `SEMANTIC_EXPLOITABILITY_DOSSIER.json` & `.md` (never auto-closing!).
 */
export async function runSemanticReachabilityTriage({
  repoDir,
  repoMap,
  ecosystem = null,
  track,
  finding,
  reachability,
  ontologySafety = null,
  reasonerCallback = null,
  force = false
} = {}) {
  const trigger = shouldRunSemanticReachability({ track, reachability, finding });
  if (!force && !trigger.needed) {
    return {
      executed: false,
      skipped: true,
      tokensUsed: 0,
      reason: trigger.reason,
      verified: false,
      autoClosePermitted: false
    };
  }

  const packet = buildReachabilityTriagePacket({
    repoDir,
    repoMap,
    ecosystem,
    finding,
    reachability,
    ontologySafety
  });

  if (typeof reasonerCallback !== 'function') {
    return {
      executed: false,
      skipped: false,
      needsAgentPickup: true,
      packetPath: packet.packetPath,
      compactPromptDigest: packet.compactPromptDigest,
      verified: false,
      autoClosePermitted: false,
      packet
    };
  }

  const rawDossier = await reasonerCallback(packet);
  const verifiedRes = verifySemanticExploitabilityDossier({ repoDir, dossier: rawDossier, packet });

  const outDir = path.join(getStateDir(repoDir), 'evidence', finding.cveId);
  fs.mkdirSync(outDir, { recursive: true });
  const jsonPath = path.join(outDir, 'SEMANTIC_EXPLOITABILITY_DOSSIER.json');
  const mdPath = path.join(outDir, 'SEMANTIC_EXPLOITABILITY_DOSSIER.md');

  const savedObj = {
    schemaVersion: '1.0',
    generatedAt: new Date().toISOString(),
    cveId: finding.cveId,
    packageKey: finding.packageKey,
    ...verifiedRes,
    packetPath: packet.packetPath
  };
  atomicWriteFileSync(jsonPath, JSON.stringify(savedObj, null, 2) + '\n');

  const md = [
    `# Layer 3.5 Semantic Exploitability Dossier — ${finding.cveId}`,
    '',
    `- **Package:** \`${finding.packageKey}@${finding.installedVersion}\``,
    `- **Verdict:** \`${verifiedRes.verdict || 'INVALID'}\` (Provenance Verified: \`${verifiedRes.verified}\`)`,
    `- **Auto-Close OpenVEX Permitted:** \`false\` *(Hard Banking Policy: AppSec sign-off always required)*`,
    '',
    '## Assessment Summary',
    verifiedRes.summary || '_No summary provided._',
    '',
    ...(verifiedRes.attackPath
      ? [
          '## Confirmed Attack Path (Fed into Agentic Test Synthesis)',
          `- **Entry Point:** \`${verifiedRes.attackPath.entryPoint || 'N/A'}\``,
          `- **Tainted Input:** \`${verifiedRes.attackPath.taintedInput || 'N/A'}\``,
          `- **Sink Call:** \`${verifiedRes.attackPath.sinkCall || 'N/A'}\``,
          ...(verifiedRes.attackPath.suggestedOfflineExploitPayload
            ? [`- **Offline Exploit PoC Hint:** \`${verifiedRes.attackPath.suggestedOfflineExploitPayload}\``]
            : []),
          ''
        ]
      : []),
    ...(verifiedRes.draftAppSecVex
      ? [
          '## Draft AppSec VEX / Priority-Downgrade Recommendation (Human Sign-Off Required)',
          `- **Proposed OpenVEX Justification:** \`${verifiedRes.draftAppSecVex.proposedJustification}\``,
          `- **Status:** \`${verifiedRes.draftAppSecVex.status}\``,
          ''
        ]
      : []),
    '## Verbatim-Verified Code Citations',
    ...(verifiedRes.verifiedCitations.length > 0
      ? verifiedRes.verifiedCitations.map(
          (c) => `- \`${c.file}${c.line ? `:${c.line}` : ''}\`: \`${c.exactQuote.slice(0, 140)}\`${c.note ? ` — ${c.note}` : ''}`
        )
      : ['- _None verified._']),
    ...(verifiedRes.violations.length > 0
      ? ['', '## Provenance Sensor Rejections', ...verifiedRes.violations.map((v) => `- ${v}`)]
      : []),
    ''
  ].join('\n');
  atomicWriteFileSync(mdPath, normalizeMarkdown(md));

  return {
    executed: true,
    skipped: false,
    ...savedObj,
    jsonPath,
    mdPath,
    packet
  };
}
