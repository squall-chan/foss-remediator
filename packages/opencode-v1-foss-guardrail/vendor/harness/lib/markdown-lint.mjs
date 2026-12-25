/**
 * Deterministic GitHub-Flavored Markdown (GFM) formatter & structural validator.
 * Ensures every generated report (HUMAN_REVIEW_REPORT.md, SUMMARY.md, PR_DESCRIPTION.md,
 * COVERAGE_IMPACT_AND_TEST_PROPOSAL.md, REMEDIATION_PLAN_PROPOSAL.md, TEST_GENERATION_PLAN.md,
 * PORTFOLIO_SUMMARY.md, SESSION_SUMMARY.md) renders cleanly in GitHub, GitLab, VS Code,
 * and Confluence with valid heading nesting, balanced code fences, and unbroken tables.
 */

/**
 * Escapes table cell content so raw pipes (`|`) or line breaks never corrupt GFM table columns.
 */
export function escapeMdCell(value) {
  if (value === null || value === undefined) return '-';
  return String(value)
    .replace(/\r?\n+/g, ' ')
    .replace(/\|/g, '\\|')
    .trim() || '-';
}

/**
 * Renders a GFM Markdown table row with every cell safely escaped.
 */
export function mdTableRow(cells) {
  return `| ${cells.map(escapeMdCell).join(' | ')} |`;
}

/**
 * Shifts heading levels inside a reusable Markdown fragment (ignoring fenced code blocks)
 * so embedded sections preserve proper heading hierarchy (e.g., `##` -> `###` under a CVE `##`).
 */
export function shiftHeadings(lines, delta = 0) {
  if (!delta) return [...lines];
  let inFence = false;
  return lines.map((line) => {
    if (/^\s*```/.test(line)) {
      inFence = !inFence;
      return line;
    }
    if (inFence) return line;
    const m = line.match(/^(#{1,6})(\s+.*)$/);
    if (!m) return line;
    const nextLevel = Math.min(6, Math.max(1, m[1].length + delta));
    return `${'#'.repeat(nextLevel)}${m[2]}`;
  });
}

/**
 * Normalizes a Markdown document for strict GFM / markdownlint hygiene:
 * - LF line endings
 * - Blank lines around headings, tables, and fenced code blocks (outside fences)
 * - No more than 1 consecutive blank line
 * - No trailing whitespace (outside fences)
 * - Single trailing newline at EOF
 */
export function normalizeMarkdown(input) {
  const rawLines = String(input || '').replace(/\r\n/g, '\n').split('\n');
  const out = [];
  let inFence = false;

  for (let i = 0; i < rawLines.length; i++) {
    const raw = rawLines[i];
    const isFence = /^\s*```/.test(raw);
    if (isFence) {
      if (!inFence && out.length > 0 && out[out.length - 1] !== '') {
        out.push('');
      }
      out.push(raw.replace(/[ \t]+$/, ''));
      inFence = !inFence;
      if (!inFence && i + 1 < rawLines.length && rawLines[i + 1].trim() !== '') {
        out.push('');
      }
      continue;
    }

    if (inFence) {
      out.push(raw);
      continue;
    }

    const line = raw.replace(/[ \t]+$/, '');
    const prev = out.length > 0 ? out[out.length - 1] : '';
    const isHeading = /^#{1,6}\s+/.test(line);
    const isTable = /^\|.*\|$/.test(line);
    const prevIsTable = /^\|.*\|$/.test(prev);
    const isList = /^\s*(?:[-*+]|\d+\.)\s+/.test(line);
    const prevIsList = /^\s*(?:[-*+]|\d+\.)\s+/.test(prev);
    const isRule = /^---+$/.test(line);

    if (isHeading && out.length > 0 && out[out.length - 1] !== '') {
      out.push('');
    }
    if (isTable && !prevIsTable && out.length > 0 && out[out.length - 1] !== '') {
      out.push('');
    }
    if (!isTable && prevIsTable && line !== '' && out[out.length - 1] !== '') {
      out.push('');
    }
    if (isRule && out.length > 0 && out[out.length - 1] !== '') {
      out.push('');
    }
    if (isList && !prevIsList && out.length > 0 && out[out.length - 1] !== '' && !/^>\s?/.test(prev)) {
      // Allow heading -> list with blank line for strict MD022/MD032 compliance
      out.push('');
    }
    if (line === '' && (out.length === 0 || out[out.length - 1] === '')) {
      continue;
    }

    out.push(line);

    if ((isHeading || isRule) && i + 1 < rawLines.length && rawLines[i + 1].trim() !== '') {
      out.push('');
    }
  }

  while (out.length > 0 && out[out.length - 1] === '') out.pop();
  return out.join('\n') + '\n';
}

/**
 * Counts unescaped pipe-delimited cells in a GFM table row.
 */
function countTableColumns(row) {
  const trimmed = row.trim().replace(/^\|/, '').replace(/\|$/, '');
  let count = 1;
  for (let i = 0; i < trimmed.length; i++) {
    if (trimmed[i] === '\\' && trimmed[i + 1] === '|') {
      i++;
      continue;
    }
    if (trimmed[i] === '|') count++;
  }
  return count;
}

/**
 * Validates that a Markdown string is structurally sound GFM:
 * 1. Balanced fenced code blocks
 * 2. Consistent column count across every row in each GFM table
 * 3. Every table has a valid alignment separator row
 * 4. No skipped heading levels (e.g., `#` jumping directly to `####`)
 * 5. No consecutive blank lines and ends with a single newline
 */
export function validateMarkdownFormat(markdown) {
  const errors = [];
  const text = String(markdown || '');
  if (!text.endsWith('\n') || text.endsWith('\n\n')) {
    errors.push('Markdown must end with exactly one trailing newline.');
  }

  const lines = text.replace(/\r\n/g, '\n').split('\n');
  let inFence = false;
  let prevHeadingLevel = 0;
  let tableExpectedCols = null;
  let tableRowIdx = 0;
  let prevBlank = false;

  for (let i = 0; i < lines.length - 1; i++) {
    const line = lines[i];
    const lineNum = i + 1;

    if (/^\s*```/.test(line)) {
      inFence = !inFence;
      tableExpectedCols = null;
      tableRowIdx = 0;
      prevBlank = false;
      continue;
    }
    if (inFence) continue;

    if (line === '') {
      if (prevBlank) errors.push(`Line ${lineNum}: consecutive blank lines.`);
      prevBlank = true;
      tableExpectedCols = null;
      tableRowIdx = 0;
      continue;
    }
    prevBlank = false;

    const hMatch = line.match(/^(#{1,6})\s+(.+)$/);
    if (hMatch) {
      const level = hMatch[1].length;
      if (prevHeadingLevel > 0 && level > prevHeadingLevel + 1) {
        errors.push(`Line ${lineNum}: heading level skipped from H${prevHeadingLevel} to H${level} ("${hMatch[2]}").`);
      }
      prevHeadingLevel = level;
      tableExpectedCols = null;
      tableRowIdx = 0;
      continue;
    }

    if (/^\|.*\|$/.test(line)) {
      const cols = countTableColumns(line);
      if (tableExpectedCols === null) {
        tableExpectedCols = cols;
        tableRowIdx = 1;
      } else {
        tableRowIdx++;
        if (cols !== tableExpectedCols) {
          errors.push(`Line ${lineNum}: table column mismatch (expected ${tableExpectedCols}, got ${cols}).`);
        }
        if (tableRowIdx === 2 && !/^\|(?:\s*:?-{3,}:?\s*\|)+$/.test(line.trim())) {
          errors.push(`Line ${lineNum}: invalid GFM table header separator row.`);
        }
      }
    } else {
      tableExpectedCols = null;
      tableRowIdx = 0;
    }
  }

  if (inFence) {
    errors.push('Unclosed fenced code block (```).');
  }

  return { valid: errors.length === 0, errors };
}
