import React from 'react';
import RemittanceDashboard from './components/RemittanceDashboard.jsx';
import FxDisclosureBanner from './components/FxDisclosureBanner.jsx';
import BeneficiaryLinkField from './components/BeneficiaryLinkField.jsx';

export default function App() {
  return (
    <main data-testid="hk-remittance-portal">
      <h1>HK Bank Cross-Border Remittance Portal</h1>
      <FxDisclosureBanner rawMarkdown="**HKMA FX Notice:** Transfers above **HKD 10,000** include real-time spread confirmation." />
      <RemittanceDashboard />
      <BeneficiaryLinkField />
    </main>
  );
}
