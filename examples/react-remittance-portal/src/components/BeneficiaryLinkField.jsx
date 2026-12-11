import React, { useState } from 'react';
import { isValidBeneficiaryUrl } from '../utils/beneficiaryLinkValidator.js';

export default function BeneficiaryLinkField() {
  const [url, setUrl] = useState('');
  const valid = url ? isValidBeneficiaryUrl(url) : null;

  return (
    <section aria-label="Beneficiary Verification Link">
      <label>
        Beneficiary Portal URL
        <input
          aria-label="Beneficiary Portal URL"
          value={url}
          onChange={(e) => setUrl(e.target.value)}
          placeholder="https://beneficiary.bank.example/verify"
        />
      </label>
      {valid === true && <span data-testid="url-status">Valid URL</span>}
      {valid === false && <span data-testid="url-status">Invalid URL</span>}
    </section>
  );
}
