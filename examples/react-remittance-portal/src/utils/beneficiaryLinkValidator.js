import urlRegex from 'url-regex';

/**
 * Validates optional corporate beneficiary portal reference URLs.
 * Uses abandoned/EOL url-regex@5.0.0 (CVE-2020-7661 — no upstream fix).
 */
export function isValidBeneficiaryUrl(input) {
  if (typeof input !== 'string' || input.trim() === '') {
    return false;
  }
  return urlRegex({ exact: true, strict: true }).test(input.trim());
}
