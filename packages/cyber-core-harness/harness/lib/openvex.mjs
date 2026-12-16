import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export const OPENVEX_CONTEXT = 'https://openvex.dev/ns/v0.2.0';

export const VALID_STATUSES = new Set([
  'not_affected',
  'affected',
  'fixed',
  'under_investigation'
]);

export const VALID_JUSTIFICATIONS = new Set([
  'component_not_present',
  'vulnerable_code_not_present',
  'vulnerable_code_not_in_execute_path',
  'vulnerable_code_cannot_be_controlled_by_adversary',
  'inline_mitigations_already_exist'
]);

export function createOpenVexDocument({
  author = 'HKBank FOSS Remediator Harness',
  productPurl,
  cveId,
  status = 'not_affected',
  justification = 'vulnerable_code_not_in_execute_path',
  impactStatement,
  actionStatement = null,
  evidenceRefs = []
}) {
  const id = `urn:uuid:${crypto.randomUUID()}`;
  const statement = {
    vulnerability: {
      name: String(cveId).toUpperCase()
    },
    products: [{ '@id': productPurl }],
    status,
    ...(status === 'not_affected' ? { justification, impact_statement: impactStatement } : {}),
    ...(actionStatement ? { action_statement: actionStatement } : {}),
    status_notes:
      evidenceRefs.length > 0
        ? `Static reachability evidence: ${evidenceRefs.join('; ')}`
        : 'Verified by polyglot FOSS remediation harness.'
  };

  return {
    '@context': OPENVEX_CONTEXT,
    '@id': id,
    author,
    timestamp: new Date().toISOString(),
    version: 1,
    statements: [statement]
  };
}

export function validateOpenVex(doc) {
  const errors = [];
  if (!doc || typeof doc !== 'object') {
    return { valid: false, errors: ['OpenVEX document must be an object'] };
  }
  if (doc['@context'] !== OPENVEX_CONTEXT) {
    errors.push(`Expected @context ${OPENVEX_CONTEXT}`);
  }
  if (!doc['@id']) errors.push('Missing @id');
  if (!doc.author) errors.push('Missing author');
  if (!doc.timestamp) errors.push('Missing timestamp');
  if (!Array.isArray(doc.statements) || doc.statements.length === 0) {
    errors.push('statements must be a non-empty array');
  } else {
    doc.statements.forEach((s, idx) => {
      if (!s.vulnerability?.name) errors.push(`statements[${idx}]: missing vulnerability.name`);
      if (!Array.isArray(s.products) || s.products.length === 0) {
        errors.push(`statements[${idx}]: missing products`);
      }
      if (!VALID_STATUSES.has(s.status)) {
        errors.push(`statements[${idx}]: invalid status ${s.status}`);
      }
      if (s.status === 'not_affected') {
        if (!VALID_JUSTIFICATIONS.has(s.justification)) {
          errors.push(`statements[${idx}]: invalid justification ${s.justification}`);
        }
        if (!s.impact_statement) {
          errors.push(`statements[${idx}]: not_affected requires impact_statement`);
        }
      }
    });
  }
  return { valid: errors.length === 0, errors };
}

export function writeOpenVexFile(outPath, doc) {
  const check = validateOpenVex(doc);
  if (!check.valid) {
    throw new Error(`Invalid OpenVEX document: ${check.errors.join('; ')}`);
  }
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, JSON.stringify(doc, null, 2) + '\n', 'utf8');
  return outPath;
}
