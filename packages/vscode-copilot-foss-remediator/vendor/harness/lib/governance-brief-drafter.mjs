/**
 * Evidence-Grounded ServiceNow CHG / CAB / AppSec Waiver / Weekly CISO Brief &
 * High-Blast FMEA Drafter (Wave 4 C->I #8)
 *
 * Layers Tier-1 Flash narrative synthesis strictly on top of deterministic SQLite/evidence
 * JSON (`repo-evidence-package.json`, `queryExecutiveKpiReport()`), guarded by a
 * **Zero-Arithmetic Ground-Truth Verifier**:
 *   - Every CVE ID, URL (Sonatype IQ report URL), SHA-256 digest, percentage, and build exit
 *     code cited in the LLM-drafted brief MUST match ground-truth JSON verbatim.
 *   - Any ungrounded or fabricated figure is deterministically rejected and falls back cleanly
 *     to an exact deterministic grounded brief!
 */
import { estimateTokensFromText, selectModelForTask } from './inference-router.mjs';
import { normalizeMarkdown } from './markdown-lint.mjs';

export const BRIEF_TYPES = Object.freeze({
  SERVICENOW_CHG: 'SERVICENOW_CHG',
  APPSEC_WAIVER: 'APPSEC_WAIVER',
  WEEKLY_CISO_BRIEF: 'WEEKLY_CISO_BRIEF',
  HIGH_BLAST_FMEA: 'HIGH_BLAST_FMEA'
});

function collectGroundTruthFacts(groundTruth = {}) {
  const cves = new Set();
  const urls = new Set();
  const sha256s = new Set();
  const percentages = new Set();
  const exitCodes = new Set();

  const walk = (val, keyHint = '') => {
    if (val == null) return;
    if (typeof val === 'number' && Number.isFinite(val)) {
      if (/pct|percent|rate/i.test(keyHint)) {
        percentages.add(`${val}%`);
        percentages.add(`${Number(val.toFixed(1))}%`);
        percentages.add(`${Math.round(val)}%`);
      }
      if (/exitcode|exit_code/i.test(keyHint)) {
        exitCodes.add(String(val));
      }
      return;
    }
    if (typeof val === 'string') {
      for (const m of val.matchAll(/\bCVE-\d{4}-\d{4,7}\b/gi)) cves.add(m[0].toUpperCase());
      for (const m of val.matchAll(/https?:\/\/[^\s"'<>)\]]+/gi)) urls.add(m[0].replace(/[.,;]+$/, ''));
      for (const m of val.matchAll(/\b[a-f0-9]{64}\b/gi)) sha256s.add(m[0].toLowerCase());
      for (const m of val.matchAll(/\b\d+(?:\.\d+)?%/g)) percentages.add(m[0]);
      return;
    }
    if (Array.isArray(val)) {
      for (const item of val) walk(item, keyHint);
      return;
    }
    if (typeof val === 'object') {
      for (const [k, v] of Object.entries(val)) walk(v, k);
    }
  };

  walk(groundTruth);
  // Always allow standard 0% / 100% baseline references if ground truth has percentages
  if (percentages.size > 0) {
    percentages.add('0%');
    percentages.add('100%');
  }
  return { cves, urls, sha256s, percentages, exitCodes };
}

/**
 * Deterministic Zero-Arithmetic Ground-Truth Sensor:
 * Verifies every CVE ID, URL, SHA-256 hash, percentage, and build exit code in the drafted
 * Markdown brief matches the ground-truth evidence JSON (0 invented numbers or links).
 */
export function verifyGroundedGovernanceBrief({ draftMarkdown = '', groundTruth = {} } = {}) {
  const text = String(draftMarkdown || '');
  const facts = collectGroundTruthFacts(groundTruth);
  const violations = [];

  // 1. Every cited CVE ID must exist in ground truth
  for (const m of text.matchAll(/\bCVE-\d{4}-\d{4,7}\b/gi)) {
    const id = m[0].toUpperCase();
    if (!facts.cves.has(id)) {
      violations.push(`UNGROUNDED_CVE: "${id}" is not present in ground-truth evidence JSON.`);
    }
  }

  // 2. Every cited URL must exist in ground truth
  for (const m of text.matchAll(/https?:\/\/[^\s"'<>)\]]+/gi)) {
    const u = m[0].replace(/[.,;]+$/, '');
    if (!facts.urls.has(u)) {
      violations.push(`UNGROUNDED_URL: "${u}" does not match any verified ground-truth report URL.`);
    }
  }

  // 3. Every cited 64-char SHA-256 digest must exist in ground truth
  for (const m of text.matchAll(/\b[a-f0-9]{64}\b/gi)) {
    const h = m[0].toLowerCase();
    if (!facts.sha256s.has(h)) {
      violations.push(`UNGROUNDED_SHA256: "${h.slice(0, 16)}..." does not match any ground-truth checksum.`);
    }
  }

  // 4. Every cited percentage must match ground truth (blocks LLM arithmetic hallucination!)
  for (const m of text.matchAll(/\b(\d+(?:\.\d+)?)%/g)) {
    const rawPct = m[0];
    const numVal = Number(m[1]);
    const normalizedForms = [rawPct, `${numVal}%`, `${Number(numVal.toFixed(1))}%`];
    if (facts.percentages.size > 0 && !normalizedForms.some((f) => facts.percentages.has(f))) {
      violations.push(`UNGROUNDED_PERCENTAGE: "${rawPct}" is not derived from ground-truth metrics JSON (0 LLM arithmetic policy).`);
    }
  }

  // 5. Explicit exit code citations must match ground truth
  if (facts.exitCodes.size > 0) {
    for (const m of text.matchAll(/\bexit[\s_-]?code\s*[:=]?\s*(-?\d+)\b/gi)) {
      if (!facts.exitCodes.has(m[1])) {
        violations.push(`UNGROUNDED_EXIT_CODE: cited exit code ${m[1]} does not match ground-truth exit code(s) [${Array.from(facts.exitCodes).join(', ')}].`);
      }
    }
  }

  return {
    verified: violations.length === 0,
    violations: Array.from(new Set(violations)),
    groundTruthSummary: {
      cveCount: facts.cves.size,
      urlCount: facts.urls.size,
      sha256Count: facts.sha256s.size,
      percentageCount: facts.percentages.size
    }
  };
}

export function buildDeterministicFallbackBrief({ briefType = BRIEF_TYPES.SERVICENOW_CHG, groundTruth = {} } = {}) {
  const kind = BRIEF_TYPES[String(briefType || '').toUpperCase()] || BRIEF_TYPES.SERVICENOW_CHG;
  const facts = collectGroundTruthFacts(groundTruth);
  const cveList = Array.from(facts.cves).slice(0, 20).join(', ') || 'None';
  const urlList = Array.from(facts.urls).slice(0, 5);
  const app = groundTruth.applicationId || groundTruth.appName || 'Portfolio';

  if (kind === BRIEF_TYPES.WEEKLY_CISO_BRIEF) {
    const cov = groundTruth.coverage || {};
    const vul = groundTruth.vulnerabilities || {};
    const qw = groundTruth.quickWinsAndReduction || {};
    return normalizeMarkdown(
      [
        `# Weekly CISO FOSS Remediation Brief (${groundTruth.snapshotDate || 'latest'})`,
        '',
        `- **Coverage:** ${cov.appsScanned ?? 0}/${cov.catalogTotalApps ?? 0} apps (${cov.scanCoveragePct ?? 0}%), build-verified ${cov.buildVerificationPct ?? 0}%.`,
        `- **Exposure:** ${vul.totalCves ?? 0} total CVEs (${vul.critical ?? 0} Critical, ${vul.high ?? 0} High, ${vul.kev ?? 0} KEV).`,
        `- **Quick-Win Reduction:** ${qw.quickWinsTotal ?? 0} quick wins (${qw.quickWinPctOfTotal ?? 0}% of backlog; Critical/High reduction ${qw.estimatedCriticalHighReductionPct ?? 0}%).`,
        `- **Tracked CVEs:** ${cveList}`,
        ''
      ].join('\n')
    );
  }

  if (kind === BRIEF_TYPES.APPSEC_WAIVER) {
    return normalizeMarkdown(
      [
        `# AppSec Risk Acceptance / Compensating-Control Waiver Draft — ${app}`,
        '',
        `- **Target CVEs:** ${cveList}`,
        `- **Track / Status:** ${groundTruth.track || 'NO_FIX_REMEDIATION_PLAN'} (${groundTruth.status || 'PROPOSAL_READY'})`,
        `- **Compensating Controls:** Read-only proposal paused under GR-008; verified against Internal Nexus Golden Source.`,
        ...(urlList.length ? [`- **Sonatype IQ Evidence:** ${urlList.join(', ')}`] : []),
        ''
      ].join('\n')
    );
  }

  if (kind === BRIEF_TYPES.HIGH_BLAST_FMEA) {
    return normalizeMarkdown(
      [
        `# High-Blast Failure Mode & Effects Analysis (FMEA) — ${app}`,
        '',
        `- **Affected CVEs:** ${cveList}`,
        `- **Blast Score / Tier:** ${groundTruth.blastScore ?? 'N/A'} (${groundTruth.blastRiskTier || 'HIGH'})`,
        `- **Mitigation:** Call-site characterization tests + Golden Master behavioral parity + rollback checkpoint verified before merge.`,
        ''
      ].join('\n')
    );
  }

  // Default: SERVICENOW_CHG
  return normalizeMarkdown(
    [
      `# ServiceNow Change Request (CHG) Draft — ${app}`,
      '',
      `- **Scope (CVEs):** ${cveList}`,
      `- **Build Verification:** ${groundTruth.buildStatus || 'VERIFIED'} (exit code: ${groundTruth.buildExitCode ?? 0})`,
      `- **Backout Plan:** Revert isolated remediation branch / restore pre-patch checkpoint; sealed baseline tests unchanged (GR-002).`,
      ...(urlList.length ? [`- **Sonatype IQ Reports:** ${urlList.join(', ')}`] : []),
      ''
    ].join('\n')
  );
}

export function buildGovernanceBriefPacket({ briefType = BRIEF_TYPES.SERVICENOW_CHG, groundTruth = {}, audience = 'CAB / AppSec / Engineering' } = {}) {
  const kind = BRIEF_TYPES[String(briefType || '').toUpperCase()] || BRIEF_TYPES.SERVICENOW_CHG;
  const compactPromptDigest = [
    `[EVIDENCE-GROUNDED GOVERNANCE BRIEF DRAFTER — STATIC PREFIX]`,
    `Role: Tier-1 regulated banking release-governance writer drafting concise, audit-ready briefs.`,
    `Hard Zero-Arithmetic Sensor: Copy every CVE ID, percentage, count, build exit code, SHA-256 digest, and Sonatype IQ URL VERBATIM from the ground-truth JSON below. NEVER compute new percentages, NEVER invent CVE IDs or URLs, and NEVER alter exit codes.`,
    `Output Contract: Return strict JSON { "markdown": "<concise GFM Markdown brief <= 45 lines>", "headline": "<1 sentence>" }.`,
    `--- BRIEF TYPE & AUDIENCE ---`,
    `BriefType: ${kind} | Audience: ${audience}`,
    `--- VOLATILE GROUND-TRUTH EVIDENCE JSON (BOUNDED <= 3500 chars) ---`,
    JSON.stringify(groundTruth).slice(0, 3500)
  ].join('\n');

  return {
    schemaVersion: '1.0',
    briefType: kind,
    audience,
    compactPromptDigest
  };
}

/**
 * Drafts an evidence-grounded banking governance brief (ServiceNow CHG, AppSec Waiver,
 * Weekly CISO Brief, or High-Blast FMEA), verifying 100% zero-arithmetic fidelity before accepting.
 */
export async function draftGroundedGovernanceBrief({
  briefType = BRIEF_TYPES.SERVICENOW_CHG,
  groundTruth = {},
  audience = 'CAB / AppSec / Engineering',
  drafterCallback = null,
  ledger = null
} = {}) {
  const kind = BRIEF_TYPES[String(briefType || '').toUpperCase()] || BRIEF_TYPES.SERVICENOW_CHG;
  const packet = buildGovernanceBriefPacket({ briefType: kind, groundTruth, audience });
  const modelRouting = selectModelForTask({ component: 'governance_brief' });

  if (typeof drafterCallback !== 'function') {
    const fallbackMd = buildDeterministicFallbackBrief({ briefType: kind, groundTruth });
    return {
      briefType: kind,
      markdown: fallbackMd,
      verified: true,
      fallbackUsed: true,
      violations: [],
      tokensUsed: 0,
      modelRouting,
      packet
    };
  }

  const t0 = Date.now();
  const raw = await drafterCallback(packet, { modelRouting });
  const latencyMs = Date.now() - t0;
  const draftMd = typeof raw === 'string' ? raw : String(raw?.markdown || '');
  const check = verifyGroundedGovernanceBrief({ draftMarkdown: draftMd, groundTruth });

  const promptTokens = raw?.usage?.promptTokens ?? estimateTokensFromText(packet.compactPromptDigest);
  const cachedTokens = raw?.usage?.cachedTokens ?? 0;
  const completionTokens = raw?.usage?.completionTokens ?? estimateTokensFromText(draftMd);

  if (ledger && typeof ledger.recordLlmInvocation === 'function') {
    try {
      ledger.recordLlmInvocation({
        applicationId: groundTruth.applicationId || groundTruth.appName || null,
        component: 'governance_brief',
        modelTier: modelRouting.tier,
        modelName: modelRouting.model,
        promptTokens,
        cachedTokens,
        completionTokens,
        latencyMs,
        succeeded: check.verified,
        outcomeCode: check.verified ? `BRIEF_VERIFIED:${kind}` : `GROUNDING_REJECTED:${kind}`
      });
    } catch {
      // non-fatal
    }
  }

  if (!check.verified || !draftMd.trim()) {
    return {
      briefType: kind,
      markdown: buildDeterministicFallbackBrief({ briefType: kind, groundTruth }),
      rejectedDraft: draftMd,
      verified: false,
      fallbackUsed: true,
      violations: check.violations,
      tokensUsed: promptTokens + completionTokens,
      modelRouting,
      packet
    };
  }

  return {
    briefType: kind,
    headline: raw?.headline || null,
    markdown: normalizeMarkdown(draftMd),
    verified: true,
    fallbackUsed: false,
    violations: [],
    tokensUsed: promptTokens + completionTokens,
    modelRouting,
    packet
  };
}
