import test from 'node:test';
import assert from 'node:assert/strict';

import { createOpenVexDocument, validateOpenVex } from '../lib/openvex.mjs';

test('createOpenVexDocument produces valid OpenVEX v0.2.0 statement', () => {
  const doc = createOpenVexDocument({
    author: 'HKBank AppSec Agent Harness',
    productPurl: 'pkg:maven/commons-io/commons-io@2.6',
    cveId: 'CVE-2021-29425',
    status: 'not_affected',
    justification: 'vulnerable_code_not_in_execute_path',
    impactStatement: 'Only FileUtils.byteCountToDisplaySize is invoked; FilenameUtils.normalize has 0 call sites.',
    evidenceRefs: ['src/main/java/com/hkbank/remittance/service/AttachmentService.java:14']
  });
  assert.equal(doc['@context'], 'https://openvex.dev/ns/v0.2.0');
  const check = validateOpenVex(doc);
  assert.equal(check.valid, true);
  assert.equal(check.errors.length, 0);
});

test('validateOpenVex rejects not_affected without valid justification', () => {
  const bad = {
    '@context': 'https://openvex.dev/ns/v0.2.0',
    '@id': 'urn:uuid:123',
    author: 'test',
    timestamp: new Date().toISOString(),
    version: 1,
    statements: [
      {
        vulnerability: { name: 'CVE-2021-29425' },
        products: [{ '@id': 'pkg:maven/commons-io/commons-io@2.6' }],
        status: 'not_affected',
        justification: 'invalid_reason'
      }
    ]
  };
  const check = validateOpenVex(bad);
  assert.equal(check.valid, false);
  assert.ok(check.errors.length > 0);
});
