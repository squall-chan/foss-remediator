import React from 'react';
import { renderDisclosureHtml } from '../utils/disclosureMarkdown.js';

export default function FxDisclosureBanner({ rawMarkdown }) {
  const html = renderDisclosureHtml(rawMarkdown);
  return (
    <aside
      data-testid="fx-disclosure-banner"
      dangerouslySetInnerHTML={{ __html: html }}
    />
  );
}
