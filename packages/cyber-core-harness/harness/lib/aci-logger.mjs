import fs from 'node:fs';
import path from 'node:path';

const ERROR_LINE_PATTERN =
  /(\[ERROR\]|ERROR:|FAILED|FAILURE|Exception|AssertionError|cannot find symbol|NoSuchMethodError|COMPILATION ERROR|Tests run:.*Failures:\s*[1-9]|Tests run:.*Errors:\s*[1-9]|BLOCKED)/i;

/**
 * Writes raw command stdout/stderr to disk and returns a token-bounded ACI digest
 * (<= maxLines) so coding agents never suffer context-window flooding from build logs.
 */
export function compactToolOutput({
  logDir,
  phase = 'tool',
  rawStdout = '',
  rawStderr = '',
  exitCode = 0,
  maxLines = 80
}) {
  fs.mkdirSync(logDir, { recursive: true });
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const logPath = path.join(logDir, `${phase}-${stamp}.log`);
  const combined = [
    rawStdout ? `=== STDOUT ===\n${rawStdout}` : '',
    rawStderr ? `=== STDERR ===\n${rawStderr}` : ''
  ]
    .filter(Boolean)
    .join('\n\n');

  fs.writeFileSync(logPath, combined, 'utf8');

  const lines = `${rawStdout}\n${rawStderr}`
    .split(/\r?\n/)
    .map((l) => l.trimEnd())
    .filter((l) => l.length > 0);

  const errorHighlights = [];
  for (const line of lines) {
    if (ERROR_LINE_PATTERN.test(line)) {
      errorHighlights.push(line);
      if (errorHighlights.length >= 15) break;
    }
  }

  let summaryLines;
  if (lines.length <= maxLines) {
    summaryLines = lines;
  } else {
    const headCount = Math.min(10, Math.floor(maxLines * 0.15));
    const highlightSlice = errorHighlights.slice(0, Math.min(15, Math.floor(maxLines * 0.35)));
    const remainingBudget = Math.max(5, maxLines - headCount - highlightSlice.length - 3);
    const tailSlice = lines.slice(-remainingBudget);

    summaryLines = [
      ...lines.slice(0, headCount),
      `... [${lines.length - headCount - tailSlice.length} lines compacted; full log: ${logPath}] ...`,
      ...(highlightSlice.length > 0 ? ['--- ERROR / DIAGNOSTIC HIGHLIGHTS ---', ...highlightSlice] : []),
      '--- TAIL ---',
      ...tailSlice
    ].slice(0, maxLines);
  }

  return {
    logPath,
    totalLines: lines.length,
    summaryLines,
    errorHighlights,
    exitCode
  };
}
