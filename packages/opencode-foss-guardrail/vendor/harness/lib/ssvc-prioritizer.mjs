/**
 * CISA SSVC (Stakeholder-Specific Vulnerability Categorization) + FIRST EPSS v4 Prioritizer (v6.0-B)
 *
 * Replaces raw CVSS-severity sorting with deterministic, 0-token, risk-based decision trees
 * aligned with CISA SSVC Deployer Decision Tree v2.1 + FIRST EPSS v4 + Code-Graph Reachability.
 *
 * Decisions & Sprint Mapping:
 *   - ACT        -> Out-of-cycle emergency remediation (SLA: 1 day)
 *   - ATTEND     -> Urgent sprint remediation (SLA: 3 days)
 *   - TRACK_STAR -> Scheduled sprint remediation (SLA: 7 days)
 *   - TRACK      -> Routine maintenance window (SLA: 30 days)
 */

export const SSVC_DECISIONS = Object.freeze({
  ACT: 'ACT',
  ATTEND: 'ATTEND',
  TRACK_STAR: 'TRACK_STAR',
  TRACK: 'TRACK'
});

const SSVC_SLA_MAP = Object.freeze({
  ACT: { slaWindow: 'out-of-cycle', slaDays: 1, sprintBucket: 'EMERGENCY_24H', baseScore: 100 },
  ATTEND: { slaWindow: '3d-sprint', slaDays: 3, sprintBucket: 'SPRINT_3D', baseScore: 75 },
  TRACK_STAR: { slaWindow: '7d-sprint', slaDays: 7, sprintBucket: 'SPRINT_7D', baseScore: 45 },
  TRACK: { slaWindow: 'routine', slaDays: 30, sprintBucket: 'ROUTINE_BACKLOG', baseScore: 15 }
});

// Classic automatable / wormable CWEs (RCE, Deserialization, Injection, SSRF, Path Traversal, XXE)
const AUTOMATABLE_CWES = new Set([
  'CWE-502',
  'CWE-78',
  'CWE-77',
  'CWE-94',
  'CWE-95',
  'CWE-917',
  'CWE-918',
  'CWE-89',
  'CWE-22',
  'CWE-611',
  'CWE-434',
  'CWE-287',
  'CWE-306'
]);

// CWEs capable of total host/process takeover
const TOTAL_IMPACT_CWES = new Set([
  'CWE-502',
  'CWE-78',
  'CWE-77',
  'CWE-94',
  'CWE-917',
  'CWE-119',
  'CWE-787',
  'CWE-416',
  'CWE-287',
  'CWE-306'
]);

// CWEs where static import-level unreachability may miss gadget/classpath/autoconfig execution
const RUNTIME_GADGET_CWES = new Set(['CWE-502', 'CWE-470', 'CWE-917', 'CWE-611']);

function normalizeCwe(cweId) {
  if (!cweId) return null;
  const m = String(cweId).toUpperCase().match(/CWE-(\d+)/);
  return m ? `CWE-${m[1]}` : null;
}

function normalizeReachability(reachability) {
  const r = String(reachability || '').trim().toUpperCase();
  if (!r) return 'UNKNOWN';
  if (
    r === 'UNREACHABLE' ||
    r === 'NOT_REACHABLE' ||
    r === 'DEAD' ||
    r === 'DEAD_DEPENDENCY' ||
    r === 'OPENVEX_NOT_AFFECTED' ||
    r === 'UNREACHABLE_VERIFIED'
  ) {
    return 'UNREACHABLE';
  }
  if (r.includes('RUNTIME') || r === 'REACHABLE_RUNTIME') return 'REACHABLE_RUNTIME';
  if (r.includes('REACHABLE') || r === 'DIRECT' || r === 'CONFIRMED') return 'REACHABLE';
  return 'UNKNOWN';
}

/**
 * Evaluates a single vulnerability finding using CISA SSVC + FIRST EPSS v4 + Reachability.
 */
export function evaluateCisaSsvcDecision({
  kev = false,
  epss = null,
  cvss = null,
  severity = null,
  cweId = null,
  cwe = null,
  reachability = null,
  hasPublicEndpoint = false,
  appTier = 2,
  automatable = null,
  cleared = false
} = {}) {
  const normalizedCwe = normalizeCwe(cweId || cwe);
  const normReachability = normalizeReachability(reachability);
  const epssNum = epss != null && Number.isFinite(Number(epss)) ? Number(epss) : null;
  const cvssNum = cvss != null && Number.isFinite(Number(cvss)) ? Number(cvss) : null;
  const sev = String(severity || '').toUpperCase();
  const tierNum = Number.isFinite(Number(appTier)) ? Number(appTier) : 2;
  const isKev = Boolean(kev);

  // 1. Exploitation state (CISA KEV + FIRST EPSS v4 probability)
  let exploitation = 'NONE';
  if (isKev || (epssNum !== null && epssNum >= 0.7)) {
    exploitation = 'ACTIVE';
  } else if ((epssNum !== null && epssNum >= 0.1) || (epssNum === null && cvssNum !== null && cvssNum >= 8.0)) {
    exploitation = 'POC';
  }

  // 2. Automatable (YES / NO)
  const isAutomatable =
    automatable !== null && automatable !== undefined
      ? Boolean(automatable)
      : Boolean(hasPublicEndpoint || (normalizedCwe && AUTOMATABLE_CWES.has(normalizedCwe)));
  const automatableState = isAutomatable ? 'YES' : 'NO';

  // 3. Technical Impact (TOTAL / PARTIAL)
  const technicalImpact =
    (cvssNum !== null && cvssNum >= 9.0) ||
    sev === 'CRITICAL' ||
    (normalizedCwe && TOTAL_IMPACT_CWES.has(normalizedCwe))
      ? 'TOTAL'
      : 'PARTIAL';

  // 4. Mission & Well-Being Impact (HIGH / MEDIUM / LOW)
  let missionImpact = 'MEDIUM';
  if (tierNum <= 1 || hasPublicEndpoint) {
    missionImpact = 'HIGH';
  } else if (tierNum >= 3) {
    missionImpact = 'LOW';
  }

  // 5. Verified Unreachable Auto-Downgrade Guard (fail-closed on KEV or deserialization/gadget CWEs)
  let decision = SSVC_DECISIONS.TRACK;
  let reachabilityDowngraded = false;
  const gadgetRisk = Boolean(normalizedCwe && RUNTIME_GADGET_CWES.has(normalizedCwe));

  if (normReachability === 'UNREACHABLE' && !isKev && !gadgetRisk) {
    decision = SSVC_DECISIONS.TRACK;
    reachabilityDowngraded = true;
  } else if (exploitation === 'ACTIVE') {
    if (automatableState === 'YES' || technicalImpact === 'TOTAL' || missionImpact === 'HIGH') {
      decision = SSVC_DECISIONS.ACT;
    } else {
      decision = SSVC_DECISIONS.ATTEND;
    }
  } else if (exploitation === 'POC') {
    if (
      (technicalImpact === 'TOTAL' && (automatableState === 'YES' || missionImpact === 'HIGH')) ||
      (automatableState === 'YES' && missionImpact === 'HIGH')
    ) {
      decision = SSVC_DECISIONS.ATTEND;
    } else {
      decision = SSVC_DECISIONS.TRACK_STAR;
    }
  } else {
    // exploitation === 'NONE'
    if (technicalImpact === 'TOTAL' && missionImpact === 'HIGH') {
      decision = SSVC_DECISIONS.TRACK_STAR;
    } else {
      decision = SSVC_DECISIONS.TRACK;
    }
  }

  const sla = SSVC_SLA_MAP[decision];
  const epssBonus = epssNum !== null ? Math.round(epssNum * 15) : 0;
  const cvssBonus = cvssNum !== null ? Math.round(cvssNum) : 0;
  const kevBonus = isKev ? 20 : 0;
  const priorityScore = cleared ? 0 : sla.baseScore + kevBonus + epssBonus + cvssBonus;

  const rationaleParts = [
    `Decision=${decision} (${sla.slaWindow})`,
    `Exploitation=${exploitation}${isKev ? ' [CISA KEV]' : ''}${epssNum !== null ? ` [EPSS=${(epssNum * 100).toFixed(1)}%]` : ''}`,
    `Automatable=${automatableState}`,
    `TechImpact=${technicalImpact}${cvssNum !== null ? ` (CVSS ${cvssNum})` : ''}`,
    `Mission=${missionImpact} (Tier-${tierNum}${hasPublicEndpoint ? ', Public' : ''})`
  ];
  if (reachabilityDowngraded) {
    rationaleParts.push(`Downgraded to TRACK via verified UNREACHABLE code-graph proof (non-KEV, non-gadget CWE)`);
  }

  return {
    decision,
    slaWindow: sla.slaWindow,
    slaDays: sla.slaDays,
    sprintBucket: sla.sprintBucket,
    priorityScore,
    reachabilityDowngraded,
    factors: {
      exploitation,
      automatable: automatableState,
      technicalImpact,
      missionImpact,
      reachability: normReachability,
      cwe: normalizedCwe
    },
    rationale: rationaleParts.join(' | ')
  };
}

/**
 * Evaluates and ranks a list of findings across a portfolio or application using CISA SSVC.
 */
export function prioritizePortfolioWithSsvc(findings = [], appContext = {}) {
  const counts = {
    ACT: 0,
    ATTEND: 0,
    TRACK_STAR: 0,
    TRACK: 0
  };
  let reachabilityDowngradedCount = 0;

  const ranked = (Array.isArray(findings) ? findings : []).map((f) => {
    const ssvc = evaluateCisaSsvcDecision({
      kev: f.kev,
      epss: f.epss,
      cvss: f.cvss,
      severity: f.severity,
      cweId: f.cwe || f.cweId || f.iqDetail?.cwe,
      reachability: f.reachability,
      hasPublicEndpoint: f.hasPublicEndpoint ?? appContext.hasPublicEndpoint ?? false,
      appTier: f.appTier ?? appContext.appTier ?? appContext.tier ?? 2,
      automatable: f.automatable,
      cleared: Boolean(f.cleared)
    });
    if (!f.cleared) {
      counts[ssvc.decision] = (counts[ssvc.decision] || 0) + 1;
    }
    if (ssvc.reachabilityDowngraded) reachabilityDowngradedCount++;
    return {
      ...f,
      ssvcDecision: ssvc.decision,
      ssvc
    };
  });

  ranked.sort((a, b) => (b.ssvc?.priorityScore || 0) - (a.ssvc?.priorityScore || 0));

  return {
    rankedFindings: ranked,
    counts,
    reachabilityDowngradedCount,
    totalEvaluated: ranked.length
  };
}
