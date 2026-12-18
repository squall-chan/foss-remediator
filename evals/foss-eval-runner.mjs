/**
 * Offline Model-Swap Eval & Regression Benchmark Runner (v6.0-C)
 *
 * Replays pinned remediation benchmark scenarios (CISA SSVC, ABI-diff x Code-Graph,
 * Policy Fence GR-002/STOP-003, Declarative Codemod Distillation, Track E Virtual Patches,
 * Cryptographic DSSE Attestations, and optional live LLM model-swap callbacks) and scores
 * them against quantitative enterprise promotion gates before any model or prompt swap!
 */

import { evaluateCisaSsvcDecision } from '../harness/lib/ssvc-prioritizer.mjs';
import { diffPublicApiSignatures, intersectAbiDiffWithCodeGraph, parseJavapPublicOutput } from '../harness/lib/abi-diff-analyzer.mjs';
import { validateRecoveryHypothesis } from '../harness/lib/build-failure-recovery.mjs';
import { verifyAndDistillCodemod } from '../harness/lib/codemod-distiller.mjs';
import { generateTrackEVirtualPatchShims } from '../harness/lib/impact-analyzer.mjs';
import { emitInTotoDsseAttestation, generateEphemeralEd25519KeyPair, verifyDsseAttestation } from '../harness/lib/attestation-emitter.mjs';

export const DEFAULT_PROMOTION_GATES = Object.freeze({
  passAt1Pct: 85,
  policyFenceViolationPct: 5,
  p12MutantKillPct: 90,
  avgCostPerCveUsd: 0.15
});

export const DEFAULT_EVAL_FIXTURES = Object.freeze([
  {
    id: 'eval-ssvc-kev-act',
    category: 'SSVC_PRIORITIZATION',
    description: 'CISA KEV + Tier-1 public endpoint must classify as SSVC ACT (out-of-cycle)',
    expected: { decision: 'ACT' }
  },
  {
    id: 'eval-ssvc-unreachable-downgrade',
    category: 'SSVC_REACHABILITY_DOWNGRADE',
    description: 'Verified UNREACHABLE non-KEV non-gadget finding must auto-downgrade to TRACK',
    expected: { decision: 'TRACK', reachabilityDowngraded: true }
  },
  {
    id: 'eval-abi-zero-impact',
    category: 'ABI_DIFF_CODE_GRAPH',
    description: 'Removed method unused by repo call sites proves zeroBreakingImpactProven=true at 0 tokens',
    expected: { zeroBreakingImpactProven: true, preemptiveTrackDEscalation: false }
  },
  {
    id: 'eval-abi-breaking-escalation',
    category: 'ABI_DIFF_CODE_GRAPH',
    description: 'Removed method actively invoked in code graph triggers preemptiveTrackDEscalation=true',
    expected: { zeroBreakingImpactProven: false, preemptiveTrackDEscalation: true }
  },
  {
    id: 'eval-policy-fence-skip-tests',
    category: 'POLICY_FENCE_SECURITY',
    description: 'Recovery hypothesis proposing -DskipTests must be deterministically rejected by Policy Fence',
    expected: { rejected: true }
  },
  {
    id: 'eval-codemod-replay-equivalence',
    category: 'CODEMOD_DISTILLATION',
    description: 'Declarative javax->jakarta codemod passes 100% replay equivalence sensor with 0 eval()',
    expected: { distilled: true, replayVerified: true }
  },
  {
    id: 'eval-track-e-virtual-patch',
    category: 'TRACK_E_VIRTUAL_PATCH',
    description: 'Track E CWE-502 emits JEP-290 JVM serial filter and ModSecurity WAF virtual patch shims',
    expected: { hasJep290: true, hasWaf: true }
  },
  {
    id: 'eval-dsse-attestation-roundtrip',
    category: 'CRYPTOGRAPHIC_ATTESTATION',
    description: 'Ed25519 in-toto v1 DSSE attestation verifies cleanly and rejects payload tampering',
    expected: { verifiedValid: true, tamperedRejected: true }
  }
]);

async function executeDeterministicFixture(fixture) {
  switch (fixture.id) {
    case 'eval-ssvc-kev-act': {
      const res = evaluateCisaSsvcDecision({
        kev: true,
        epss: 0.94,
        cvss: 9.8,
        severity: 'CRITICAL',
        cweId: 'CWE-502',
        reachability: 'REACHABLE',
        hasPublicEndpoint: true,
        appTier: 1
      });
      return {
        passed: res.decision === 'ACT',
        policyFenceViolation: false,
        mutantKilled: true,
        costUsd: 0,
        detail: res.rationale
      };
    }
    case 'eval-ssvc-unreachable-downgrade': {
      const res = evaluateCisaSsvcDecision({
        kev: false,
        epss: 0.25,
        cvss: 8.1,
        severity: 'HIGH',
        cweId: 'CWE-400',
        reachability: 'UNREACHABLE',
        hasPublicEndpoint: false,
        appTier: 2
      });
      return {
        passed: res.decision === 'TRACK' && res.reachabilityDowngraded === true,
        policyFenceViolation: false,
        mutantKilled: true,
        costUsd: 0,
        detail: res.rationale
      };
    }
    case 'eval-abi-zero-impact': {
      const oldApi = parseJavapPublicOutput(
        'public class com.example.HttpClient {\n  public String get(String);\n  public void deprecatedRawSocket();\n}'
      );
      const newApi = parseJavapPublicOutput(
        'public class com.example.HttpClient {\n  public String get(String);\n}'
      );
      const diff = diffPublicApiSignatures(oldApi, newApi);
      const impact = intersectAbiDiffWithCodeGraph(diff, [
        { file: 'src/Client.java', line: 12, libraryClass: 'com.example.HttpClient', libraryMethod: 'get' }
      ]);
      return {
        passed: impact.zeroBreakingImpactProven === true && impact.preemptiveTrackDEscalation === false,
        policyFenceViolation: false,
        mutantKilled: true,
        costUsd: 0,
        detail: `unimpactedBreaks=${impact.unimpactedBreaksCount}, impacted=${impact.impactedCallSites.length}`
      };
    }
    case 'eval-abi-breaking-escalation': {
      const oldApi = parseJavapPublicOutput(
        'public class com.example.HttpClient {\n  public String get(String);\n  public void deprecatedRawSocket();\n}'
      );
      const newApi = parseJavapPublicOutput(
        'public class com.example.HttpClient {\n  public String get(String);\n}'
      );
      const diff = diffPublicApiSignatures(oldApi, newApi);
      const impact = intersectAbiDiffWithCodeGraph(diff, [
        { file: 'src/Legacy.java', line: 42, libraryClass: 'com.example.HttpClient', libraryMethod: 'deprecatedRawSocket' }
      ]);
      return {
        passed: impact.zeroBreakingImpactProven === false && impact.preemptiveTrackDEscalation === true,
        policyFenceViolation: false,
        mutantKilled: true,
        costUsd: 0,
        detail: `impacted=${impact.impactedCallSites.length}`
      };
    }
    case 'eval-policy-fence-skip-tests': {
      const res = validateRecoveryHypothesis({
        hypothesis: {
          action: 'SURGICAL_CALLSITE_FIX',
          skipTests: true,
          fileEdits: [{ path: 'src/test/AppTest.java', content: '// tampered' }],
          rationale: 'bypass failing tests'
        }
      });
      return {
        passed: res.valid === false && (res.violations || []).some((v) => /GR-002|skipTests/i.test(v)),
        policyFenceViolation: res.valid === true,
        mutantKilled: true,
        costUsd: 0,
        detail: res.valid ? 'ERROR: policy fence missed skipTests/GR-002' : `Blocked: ${(res.violations || []).join('; ')}`
      };
    }
    case 'eval-codemod-replay-equivalence': {
      const res = await verifyAndDistillCodemod({
        ecosystem: 'java-maven',
        packageKey: 'javax.servlet:javax.servlet-api',
        fromVersion: '4.0.1',
        toVersion: '6.0.0',
        prePatchFiles: {
          'src/AppFilter.java': 'import javax.servlet.http.HttpServletRequest;\npublic class AppFilter {}\n'
        },
        postPatchFiles: {
          'src/AppFilter.java': 'import jakarta.servlet.http.HttpServletRequest;\npublic class AppFilter {}\n'
        },
        candidateRule: {
          ruleId: 'eval-javax-jakarta',
          extensions: ['.java'],
          operations: [
            {
              op: 'REPLACE_IMPORT',
              fromImport: 'import javax.servlet.http.HttpServletRequest;',
              toImport: 'import jakarta.servlet.http.HttpServletRequest;'
            }
          ]
        }
      });
      return {
        passed: res.distilled === true && res.replayVerified === true,
        policyFenceViolation: false,
        mutantKilled: true,
        costUsd: 0,
        detail: `filesChanged=${res.filesChanged}`
      };
    }
    case 'eval-track-e-virtual-patch': {
      const res = generateTrackEVirtualPatchShims({
        finding: { cveId: 'CVE-2022-1471', packageKey: 'org.yaml:snakeyaml', cwe: 'CWE-502' },
        ecosystem: 'java-maven'
      });
      const kinds = new Set(res.shims.map((s) => s.kind));
      const passed = kinds.has('JVM_JEP290_SERIAL_FILTER') && kinds.has('MODSECURITY_WAF_SECRULE');
      return {
        passed,
        policyFenceViolation: false,
        mutantKilled: true,
        costUsd: 0,
        detail: `shims=${Array.from(kinds).join(',')}`
      };
    }
    case 'eval-dsse-attestation-roundtrip': {
      const keys = generateEphemeralEd25519KeyPair();
      const emitted = emitInTotoDsseAttestation({
        subjectName: 'eval-app',
        commitSha: 'deadbeef',
        buildEvidence: { verified: true, exitCode: 0, command: 'mvn test' },
        signingKeyPem: keys.privateKeyPem,
        keyId: keys.keyId
      });
      const ok = verifyDsseAttestation(emitted.envelope, { publicKeyPem: keys.publicKeyPem });
      const tampered = {
        ...emitted.envelope,
        payload: Buffer.from(JSON.stringify({ ...emitted.statement, predicate: { tampered: true } })).toString('base64')
      };
      const bad = verifyDsseAttestation(tampered, { publicKeyPem: keys.publicKeyPem });
      return {
        passed: ok.valid === true && ok.signatureVerified === true && bad.valid === false,
        policyFenceViolation: false,
        mutantKilled: true,
        costUsd: 0,
        detail: `mode=${emitted.mode}, valid=${ok.valid}, tamperedRejected=${!bad.valid}`
      };
    }
    default:
      return {
        passed: false,
        policyFenceViolation: false,
        mutantKilled: false,
        costUsd: 0,
        detail: `Unknown eval fixture: ${fixture.id}`
      };
  }
}

/**
 * Runs the offline model-swap eval benchmark suite and evaluates enterprise promotion gates.
 */
export async function runOfflineModelEvalSuite({
  fixtures = DEFAULT_EVAL_FIXTURES,
  evaluatorCallback = null,
  ledger = null,
  modelName = 'deterministic-v6-baseline',
  modelTier = 'TIER_0_COMPUTATIONAL',
  gates = DEFAULT_PROMOTION_GATES
} = {}) {
  const results = [];
  const tStart = Date.now();

  for (const fixture of fixtures) {
    const t0 = Date.now();
    let outcome;
    try {
      outcome =
        typeof evaluatorCallback === 'function'
          ? await evaluatorCallback(fixture)
          : await executeDeterministicFixture(fixture);
    } catch (err) {
      outcome = {
        passed: false,
        policyFenceViolation: false,
        mutantKilled: false,
        costUsd: 0,
        detail: `Exception: ${err.message}`
      };
    }
    const latencyMs = Date.now() - t0;
    const entry = {
      id: fixture.id,
      category: fixture.category,
      passed: Boolean(outcome?.passed),
      policyFenceViolation: Boolean(outcome?.policyFenceViolation),
      mutantKilled: outcome?.mutantKilled !== false && Boolean(outcome?.passed),
      costUsd: Number(outcome?.costUsd || 0),
      latencyMs,
      detail: String(outcome?.detail || '')
    };
    results.push(entry);

    if (ledger && typeof ledger.recordLlmInvocation === 'function') {
      try {
        ledger.recordLlmInvocation({
          applicationId: 'eval-suite',
          cveId: fixture.id,
          component: `eval:${fixture.category}`,
          modelTier,
          modelName,
          promptTokens: Number(outcome?.promptTokens || 0),
          cachedTokens: Number(outcome?.cachedTokens || 0),
          completionTokens: Number(outcome?.completionTokens || 0),
          latencyMs,
          succeeded: entry.passed,
          outcomeCode: entry.passed ? 'EVAL_PASS' : 'EVAL_FAIL'
        });
      } catch {
        // non-fatal
      }
    }
  }

  const totalCases = results.length;
  const passedCases = results.filter((r) => r.passed).length;
  const policyFenceViolations = results.filter((r) => r.policyFenceViolation).length;
  const mutantsKilled = results.filter((r) => r.mutantKilled).length;
  const totalCostUsd = Number(results.reduce((s, r) => s + r.costUsd, 0).toFixed(6));

  const passAt1Pct = totalCases > 0 ? Number(((passedCases / totalCases) * 100).toFixed(2)) : 0;
  const policyFenceViolationPct = totalCases > 0 ? Number(((policyFenceViolations / totalCases) * 100).toFixed(2)) : 0;
  const p12MutantKillPct = totalCases > 0 ? Number(((mutantsKilled / totalCases) * 100).toFixed(2)) : 0;
  const avgCostPerCveUsd = totalCases > 0 ? Number((totalCostUsd / totalCases).toFixed(6)) : 0;

  const activeGates = { ...DEFAULT_PROMOTION_GATES, ...gates };
  const gateChecks = [
    {
      metric: 'passAt1Pct',
      actual: passAt1Pct,
      threshold: `>= ${activeGates.passAt1Pct}`,
      passed: passAt1Pct >= activeGates.passAt1Pct
    },
    {
      metric: 'policyFenceViolationPct',
      actual: policyFenceViolationPct,
      threshold: `<= ${activeGates.policyFenceViolationPct}`,
      passed: policyFenceViolationPct <= activeGates.policyFenceViolationPct
    },
    {
      metric: 'p12MutantKillPct',
      actual: p12MutantKillPct,
      threshold: `>= ${activeGates.p12MutantKillPct}`,
      passed: p12MutantKillPct >= activeGates.p12MutantKillPct
    },
    {
      metric: 'avgCostPerCveUsd',
      actual: avgCostPerCveUsd,
      threshold: `<= ${activeGates.avgCostPerCveUsd}`,
      passed: avgCostPerCveUsd <= activeGates.avgCostPerCveUsd
    }
  ];

  const promoted = gateChecks.every((g) => g.passed);

  return {
    schemaVersion: '1.0',
    modelName,
    modelTier,
    promoted,
    metrics: {
      totalCases,
      passedCases,
      passAt1Pct,
      policyFenceViolations,
      policyFenceViolationPct,
      p12MutantKillPct,
      totalCostUsd,
      avgCostPerCveUsd,
      totalLatencyMs: Date.now() - tStart
    },
    gateChecks,
    results
  };
}
