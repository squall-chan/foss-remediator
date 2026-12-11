import marked from 'marked';

/**
 * Converts HKMA FX disclosure markdown into HTML for the portal banner.
 * Uses marked v3 default function export: marked(rawMarkdown) — REMOVED in marked >=4.x!
 */
export function renderDisclosureHtml(rawMarkdown) {
  if (typeof rawMarkdown !== 'string' || rawMarkdown.trim() === '') {
    return '<p>No FX disclosure available.</p>';
  }
  return marked(rawMarkdown).trim();
}
