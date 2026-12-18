/**
 * CycloneDX 1.6 CDXA (Attestations) + Embedded VEX + in-toto v1 / DSSE Cryptographic Attestation Emitter (v6.0-B)
 *
 * Produces zero-dependency, auditor-grade, tamper-evident remediation artifacts aligned with:
 *   - OWASP CycloneDX 1.6 Specification (SBOM + VEX + CDXA Compliance Declarations)
 *   - in-toto Attestation Framework v1.0 + DSSE (Dead Simple Signing Envelope) v1.0
 *   - HKMA TM-G-1 / C-RAF & NIST SP 800-218 (SSDF) audit evidence standards
 */

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

export const IN_TOTO_STATEMENT_TYPE = 'https://in-toto.io/Statement/v1';
export const FOSS_REMEDIATION_PREDICATE_TYPE = 'https://foss-remediator.dev/attestations/remediation-evidence/v1';
export const DSSE_PAYLOAD_TYPE = 'application/vnd.in-toto+json';

const DEFAULT_COMPLIANCE_STANDARDS = Object.freeze([
  {
    id: 'HKMA-TM-G-1',
    name: 'HKMA Supervisory Policy Manual TM-G-1 (General Principles for Technology Risk Management)',
    requirementRef: 'TM-G-1-4.3-PATCH-AND-VULN-MGMT',
    requirementText: 'Timely assessment, remediation, regression verification, and audit logging of third-party software vulnerabilities.'
  },
  {
    id: 'HKMA-C-RAF',
    name: 'HKMA Cyber Resilience Assessment Framework (C-RAF)',
    requirementRef: 'C-RAF-SUPPLY-CHAIN-INTEGRITY',
    requirementText: 'Software bill of materials, dependency provenance verification, and tamper-evident change evidence.'
  },
  {
    id: 'NIST-SSDF',
    name: 'NIST SP 800-218 Secure Software Development Framework (SSDF)',
    requirementRef: 'SSDF-PW.4-RV.1',
    requirementText: 'Reuse well-secured software components and identify, confirm, and remediate vulnerabilities continuously.'
  }
]);

export function sha256Buffer(input) {
  return crypto.createHash('sha256').update(input).digest('hex');
}

/**
 * Computes canonical DSSE v1 Pre-Authentication Encoding (PAE):
 *   "DSSEv1 " + LEN(type) + " " + type + " " + LEN(body) + " " + body
 */
export function computeDssePae(payloadType, payloadBuffer) {
  const typeBytes = Buffer.from(String(payloadType || DSSE_PAYLOAD_TYPE), 'utf8');
  const bodyBytes = Buffer.isBuffer(payloadBuffer) ? payloadBuffer : Buffer.from(String(payloadBuffer || ''), 'utf8');
  return Buffer.concat([
    Buffer.from(`DSSEv1 ${typeBytes.length} `, 'utf8'),
    typeBytes,
    Buffer.from(` ${bodyBytes.length} `, 'utf8'),
    bodyBytes
  ]);
}

/**
 * Generates an ephemeral Ed25519 key pair (PKCS8 private + SPKI public PEM) using built-in node:crypto.
 */
export function generateEphemeralEd25519KeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
  });
  const keyId = `ed25519:${sha256Buffer(publicKey).slice(0, 16)}`;
  return { keyId, publicKeyPem: publicKey, privateKeyPem: privateKey };
}

function mapVexState(finding) {
  if (finding?.vexState) return finding.vexState;
  const track = String(finding?.track || '').toUpperCase();
  if (track === 'OPENVEX_NOT_AFFECTED' || String(finding?.reachability || '').toUpperCase() === 'UNREACHABLE') {
    return 'not_affected';
  }
  if (finding?.cleared) return 'resolved';
  if (track === 'NO_FIX_REMEDIATION_PLAN') return 'in_triage';
  return 'exploitable';
}

/**
 * Builds a valid CycloneDX 1.6 JSON document combining:
 *   1. SBOM `components[]`
 *   2. Embedded VEX `vulnerabilities[]`
 *   3. CDXA `declarations` (CycloneDX Attestations mapped to HKMA TM-G-1, C-RAF, NIST SSDF)
 */
export function buildCycloneDx16WithCdxaAndVex({
  appName = 'unknown-app',
  appVersion = '0.0.0',
  gitRepoUrl = null,
  commitSha = null,
  components = [],
  findings = [],
  vexStatements = [],
  buildVerified = false,
  iqReportUrl = null,
  complianceFrameworks = ['HKMA-TM-G-1', 'HKMA-C-RAF', 'NIST-SSDF'],
  assessorName = 'FOSS Remediator Automated Verification Harness',
  timestamp = new Date().toISOString()
} = {}) {
  const serialNumber = `urn:uuid:${crypto.randomUUID()}`;
  const selectedStandards = DEFAULT_COMPLIANCE_STANDARDS.filter(
    (s) => !Array.isArray(complianceFrameworks) || complianceFrameworks.length === 0 || complianceFrameworks.includes(s.id)
  );
  const standards = selectedStandards.length > 0 ? selectedStandards : DEFAULT_COMPLIANCE_STANDARDS;

  const normalizedComponents = (Array.isArray(components) ? components : []).map((c, idx) => ({
    type: c.type || 'library',
    'bom-ref': c.bomRef || c.purl || `comp-${idx + 1}`,
    name: c.name || c.packageKey || `component-${idx + 1}`,
    version: c.version || c.targetVersion || c.installedVersion || '0.0.0',
    ...(c.purl ? { purl: c.purl } : {}),
    ...(c.hashes ? { hashes: c.hashes } : {})
  }));

  const vexByCve = new Map();
  for (const v of Array.isArray(vexStatements) ? vexStatements : []) {
    if (v?.cveId) vexByCve.set(String(v.cveId).toUpperCase(), v);
  }

  const vulnerabilities = (Array.isArray(findings) ? findings : []).map((f) => {
    const id = String(f.cveId || f.findingId || 'UNKNOWN').toUpperCase();
    const vex = vexByCve.get(id);
    const state = vex?.state || mapVexState(f);
    const justification =
      vex?.justification ||
      (state === 'not_affected' ? 'code_not_reachable' : undefined);
    return {
      id,
      source: {
        name: f.discoverySource || 'Sonatype IQ / NVD',
        ...(iqReportUrl ? { url: iqReportUrl } : {})
      },
      ratings: [
        {
          severity: String(f.severity || 'unknown').toLowerCase(),
          ...(f.cvss != null ? { score: Number(f.cvss), method: 'CVSSv31' } : {})
        }
      ],
      ...(f.cwe ? { cwes: [Number(String(f.cwe).replace(/\D+/g, ''))].filter((n) => Number.isFinite(n) && n > 0) } : {}),
      analysis: {
        state,
        ...(justification ? { justification } : {}),
        detail:
          vex?.detail ||
          f.plainEnglishSummary ||
          f.recommendedAction ||
          `Track=${f.track || 'N/A'}; SSVC=${f.ssvcDecision || 'N/A'}; Cleared=${Boolean(f.cleared)}`
      },
      affects: [
        {
          ref: f.purl || f.packageKey || f.resourceKey || `${appName}@${appVersion}`
        }
      ]
    };
  });

  const clearedCount = (findings || []).filter((f) => f.cleared).length;
  const totalCount = (findings || []).length;
  const assessorRef = 'assessor-foss-remediator';
  const evidenceRef = 'evidence-build-and-iq-scan';

  const claims = standards.map((std, idx) => {
    const claimRef = `claim-${std.id.toLowerCase()}-${idx + 1}`;
    const conformanceScore = buildVerified ? (totalCount === 0 ? 1.0 : Number((clearedCount / totalCount).toFixed(3))) : 0.0;
    return {
      'bom-ref': claimRef,
      target: `app:${appName}@${commitSha || appVersion}`,
      predicate: std.requirementText,
      reasoning: `Automated remediation verified ${clearedCount}/${totalCount} vulnerabilities; real build verified=${buildVerified}.`,
      evidence: [evidenceRef],
      _meta: { std, conformanceScore }
    };
  });

  const declarations = {
    assessors: [
      {
        'bom-ref': assessorRef,
        thirdParty: false,
        organization: { name: assessorName }
      }
    ],
    attestations: [
      {
        summary: `FOSS Remediator automated verification attestation for ${appName} (${clearedCount}/${totalCount} cleared; buildVerified=${buildVerified}).`,
        assessor: assessorRef,
        map: claims.map((c) => ({
          requirement: c._meta.std.requirementRef,
          claims: [c['bom-ref']],
          conformance: {
            score: c._meta.conformanceScore,
            rationale: c.reasoning
          }
        }))
      }
    ],
    claims: claims.map(({ _meta, ...cleanClaim }) => cleanClaim),
    evidence: [
      {
        'bom-ref': evidenceRef,
        propertyName: 'foss-remediator.build-and-sca-verification',
        description: `Real build verification (${buildVerified ? 'PASSED' : 'UNVERIFIED'}) and SCA report evidence${iqReportUrl ? ` (${iqReportUrl})` : ''}.`,
        created: timestamp,
        data: [
          {
            name: 'verification-summary',
            contents: {
              attachment: {
                contentType: 'application/json',
                encoding: 'base64',
                content: Buffer.from(
                  JSON.stringify({
                    appName,
                    commitSha,
                    buildVerified: Boolean(buildVerified),
                    clearedCount,
                    totalCount,
                    iqReportUrl: iqReportUrl || null
                  }),
                  'utf8'
                ).toString('base64')
              }
            }
          }
        ]
      }
    ],
    standards: standards.map((s) => ({
      'bom-ref': s.id,
      name: s.name,
      requirements: [
        {
          'bom-ref': s.requirementRef,
          identifier: s.requirementRef,
          text: s.requirementText
        }
      ]
    }))
  };

  const doc = {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber,
    version: 1,
    metadata: {
      timestamp,
      tools: {
        components: [
          {
            type: 'application',
            name: 'foss-remediator',
            version: '6.0.0'
          }
        ]
      },
      component: {
        type: 'application',
        'bom-ref': `app:${appName}@${commitSha || appVersion}`,
        name: appName,
        version: appVersion,
        ...(gitRepoUrl
          ? {
              externalReferences: [{ type: 'vcs', url: gitRepoUrl }]
            }
          : {})
      }
    },
    components: normalizedComponents,
    vulnerabilities,
    declarations
  };

  return {
    document: doc,
    sha256: sha256Buffer(JSON.stringify(doc)),
    summary: {
      specVersion: '1.6',
      componentCount: normalizedComponents.length,
      vulnerabilityCount: vulnerabilities.length,
      claimCount: claims.length,
      standards: standards.map((s) => s.id)
    }
  };
}

/**
 * Emits a tamper-evident in-toto v1 Statement wrapped in a canonical DSSE v1 Envelope.
 * Supports Ed25519/RSA/ECDSA PEM private keys, HMAC-SHA256 secret, or unsigned canonical mode.
 */
export function emitInTotoDsseAttestation({
  outPath = null,
  subjectName = 'remediation-bundle',
  subjectDigestSha256 = null,
  commitSha = null,
  diffSha256 = null,
  buildEvidence = null,
  ciGateResult = null,
  iqReportUrl = null,
  sealedTestHashes = [],
  cyclonedxSha256 = null,
  signingKeyPem = null,
  hmacSecret = null,
  keyId = null,
  timestamp = new Date().toISOString()
} = {}) {
  const predicate = {
    generatedAt: timestamp,
    builder: {
      id: 'https://foss-remediator.dev/harness/v6.0',
      deterministicGate: true
    },
    source: {
      commitSha: commitSha || null,
      diffSha256: diffSha256 || null
    },
    verification: {
      buildVerified: Boolean(buildEvidence?.verified ?? buildEvidence?.exitCode === 0),
      buildExitCode: buildEvidence?.exitCode ?? null,
      buildCommand: buildEvidence?.command || null,
      ciGatePassed: ciGateResult ? Boolean(ciGateResult.passed ?? ciGateResult.ok) : null,
      iqReportUrl: iqReportUrl || null,
      sealedTestHashes: Array.isArray(sealedTestHashes) ? sealedTestHashes : [],
      cyclonedxSha256: cyclonedxSha256 || null
    }
  };

  const resolvedDigest = subjectDigestSha256 || diffSha256 || sha256Buffer(JSON.stringify(predicate));

  const statement = {
    _type: IN_TOTO_STATEMENT_TYPE,
    subject: [
      {
        name: subjectName,
        digest: {
          sha256: resolvedDigest
        }
      }
    ],
    predicateType: FOSS_REMEDIATION_PREDICATE_TYPE,
    predicate
  };

  const payloadJson = JSON.stringify(statement);
  const payloadBuffer = Buffer.from(payloadJson, 'utf8');
  const pae = computeDssePae(DSSE_PAYLOAD_TYPE, payloadBuffer);

  let mode = 'UNSIGNED_CANONICAL';
  const signatures = [];

  if (signingKeyPem) {
    const keyObj = crypto.createPrivateKey(signingKeyPem);
    const alg = keyObj.asymmetricKeyType === 'ed25519' || keyObj.asymmetricKeyType === 'ed448' ? null : 'sha256';
    const sigBuf = crypto.sign(alg, pae, keyObj);
    const resolvedKeyId = keyId || `${keyObj.asymmetricKeyType || 'pem'}:${sha256Buffer(signingKeyPem).slice(0, 12)}`;
    signatures.push({
      keyid: resolvedKeyId,
      sig: sigBuf.toString('base64')
    });
    mode = keyObj.asymmetricKeyType === 'ed25519' ? 'ED25519_PEM' : 'ASYMMETRIC_PEM';
  } else if (hmacSecret) {
    const sigBuf = crypto.createHmac('sha256', String(hmacSecret)).update(pae).digest();
    signatures.push({
      keyid: keyId || 'hmac-sha256',
      sig: sigBuf.toString('base64')
    });
    mode = 'HMAC_SHA256';
  }

  const envelope = {
    payloadType: DSSE_PAYLOAD_TYPE,
    payload: payloadBuffer.toString('base64'),
    signatures
  };

  const envelopeSha256 = sha256Buffer(JSON.stringify(envelope));

  if (outPath) {
    fs.mkdirSync(path.dirname(path.resolve(outPath)), { recursive: true });
    fs.writeFileSync(path.resolve(outPath), JSON.stringify(envelope, null, 2), 'utf8');
  }

  return {
    envelope,
    statement,
    mode,
    envelopeSha256,
    outPath: outPath ? path.resolve(outPath) : null
  };
}

/**
 * Verifies a DSSE v1 Envelope wrapping an in-toto v1 Statement.
 */
export function verifyDsseAttestation(envelope, { publicKeyPem = null, hmacSecret = null } = {}) {
  if (!envelope || typeof envelope !== 'object' || typeof envelope.payload !== 'string') {
    return { valid: false, signatureVerified: false, mode: 'INVALID', statement: null, error: 'Malformed DSSE envelope' };
  }
  const payloadType = envelope.payloadType || DSSE_PAYLOAD_TYPE;
  const payloadBuffer = Buffer.from(envelope.payload, 'base64');
  let statement = null;
  try {
    statement = JSON.parse(payloadBuffer.toString('utf8'));
  } catch (err) {
    return { valid: false, signatureVerified: false, mode: 'INVALID', statement: null, error: `Invalid payload JSON: ${err.message}` };
  }

  if (statement._type !== IN_TOTO_STATEMENT_TYPE || !Array.isArray(statement.subject) || statement.subject.length === 0) {
    return { valid: false, signatureVerified: false, mode: 'INVALID', statement, error: 'Payload is not a valid in-toto v1 Statement' };
  }

  const pae = computeDssePae(payloadType, payloadBuffer);
  const sigs = Array.isArray(envelope.signatures) ? envelope.signatures : [];

  if (publicKeyPem) {
    if (sigs.length === 0) {
      return { valid: false, signatureVerified: false, mode: 'ASYMMETRIC_PEM', statement, error: 'No signatures present in envelope' };
    }
    const pubKey = crypto.createPublicKey(publicKeyPem);
    const alg = pubKey.asymmetricKeyType === 'ed25519' || pubKey.asymmetricKeyType === 'ed448' ? null : 'sha256';
    const ok = sigs.some((s) => {
      try {
        return crypto.verify(alg, pae, pubKey, Buffer.from(String(s.sig || ''), 'base64'));
      } catch {
        return false;
      }
    });
    return {
      valid: ok,
      signatureVerified: ok,
      mode: pubKey.asymmetricKeyType === 'ed25519' ? 'ED25519_PEM' : 'ASYMMETRIC_PEM',
      statement,
      error: ok ? null : 'Cryptographic signature verification failed'
    };
  }

  if (hmacSecret) {
    if (sigs.length === 0) {
      return { valid: false, signatureVerified: false, mode: 'HMAC_SHA256', statement, error: 'No signatures present in envelope' };
    }
    const expected = crypto.createHmac('sha256', String(hmacSecret)).update(pae).digest();
    const ok = sigs.some((s) => {
      try {
        const actual = Buffer.from(String(s.sig || ''), 'base64');
        return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
      } catch {
        return false;
      }
    });
    return {
      valid: ok,
      signatureVerified: ok,
      mode: 'HMAC_SHA256',
      statement,
      error: ok ? null : 'HMAC-SHA256 signature verification failed'
    };
  }

  return {
    valid: true,
    signatureVerified: false,
    mode: sigs.length > 0 ? 'UNVERIFIED_KEY_NOT_PROVIDED' : 'UNSIGNED_CANONICAL',
    statement,
    error: null
  };
}
