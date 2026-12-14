import fs from 'node:fs';
import path from 'node:path';
import { mdTableRow, normalizeMarkdown } from './markdown-lint.mjs';

const HEADER_ALIASES = {
  repoUrl: ['github_url', 'repo_url', 'repository_url', 'repository', 'repo', 'url', 'git_url'],
  cveId: ['cve_id', 'cve', 'cve_number', 'vulnerability_id', 'vuln_id', 'advisory_id'],
  branch: ['branch', 'git_branch', 'target_branch'],
  appName: ['app_name', 'application', 'service', 'service_name', 'app'],
  packageKey: ['package_key', 'package_name', 'package', 'dependency', 'component', 'purl'],
  installedVersion: ['installed_version', 'current_version', 'version'],
  fixedVersion: ['fixed_version', 'fix_version', 'patched_version'],
  severity: ['severity', 'risk', 'risk_level'],
  cvss: ['cvss', 'cvss_score'],
  scanner: ['scanner', 'tool', 'source'],
  filePath: ['file_path', 'file', 'manifest'],
  slaDueDate: ['sla_due_date', 'due_date', 'sla'],
  sonatypeIqReport: [
    'sonatype_iq_report',
    'sonatypeiq_report',
    'sonatype_iq_url',
    'sonatypeiq_url',
    'iq_report',
    'iq_report_url',
    'nexus_iq_report',
    'nexus_iq_url',
    'sonatype_report',
    'sonatype_report_url'
  ],
  notes: ['notes', 'description', 'remarks']
};

function normalizeHeader(h) {
  return String(h || '')
    .replace(/^\uFEFF/, '')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '');
}

function mapCanonicalField(rawHeader) {
  const norm = normalizeHeader(rawHeader);
  for (const [canonical, aliases] of Object.entries(HEADER_ALIASES)) {
    if (aliases.includes(norm)) return canonical;
  }
  return norm;
}

/**
 * RFC-4180 compliant CSV line tokenizer supporting quoted fields, embedded commas, and escaped quotes.
 */
function parseCsvRecords(text) {
  const clean = String(text || '').replace(/^\uFEFF/, '');
  const records = [];
  let row = [];
  let field = '';
  let inQuotes = false;

  for (let i = 0; i < clean.length; i++) {
    const ch = clean[i];
    const next = clean[i + 1];

    if (inQuotes) {
      if (ch === '"' && next === '"') {
        field += '"';
        i++;
      } else if (ch === '"') {
        inQuotes = false;
      } else {
        field += ch;
      }
      continue;
    }

    if (ch === '"') {
      inQuotes = true;
    } else if (ch === ',') {
      row.push(field.trim());
      field = '';
    } else if (ch === '\r' && next === '\n') {
      row.push(field.trim());
      records.push(row);
      row = [];
      field = '';
      i++;
    } else if (ch === '\n' || ch === '\r') {
      row.push(field.trim());
      records.push(row);
      row = [];
      field = '';
    } else {
      field += ch;
    }
  }

  if (field.length > 0 || row.length > 0) {
    row.push(field.trim());
    records.push(row);
  }
  return records.filter((r) => r.some((cell) => cell.length > 0));
}

export function parseCiCsv(csvText) {
  const records = parseCsvRecords(csvText);
  if (records.length < 2) {
    return { rows: [], warnings: ['CSV contains no data rows'] };
  }

  const headers = records[0].map(mapCanonicalField);
  const warnings = [];
  const rows = [];
  const seen = new Set();

  for (let i = 1; i < records.length; i++) {
    const raw = records[i];
    const obj = {};
    for (let c = 0; c < headers.length; c++) {
      obj[headers[c]] = raw[c] ?? '';
    }

    const repoUrl = (obj.repoUrl || '').trim();
    const cveId = (obj.cveId || '').trim().toUpperCase();
    if (!repoUrl || !cveId) {
      warnings.push(`Row ${i + 1}: skipped because repoUrl or cveId is missing`);
      continue;
    }

    const dedupKey = `${repoUrl}::${cveId}`;
    if (seen.has(dedupKey)) {
      warnings.push(`Row ${i + 1}: Duplicate entry skipped for ${repoUrl} (${cveId})`);
      continue;
    }
    seen.add(dedupKey);

    rows.push({
      rowNumber: i + 1,
      repoUrl,
      cveId,
      branch: obj.branch || null,
      appName: obj.appName || null,
      packageKey: obj.packageKey || null,
      installedVersion: obj.installedVersion || null,
      fixedVersion: obj.fixedVersion || null,
      severity: obj.severity ? obj.severity.toUpperCase() : null,
      cvss: obj.cvss ? Number(obj.cvss) : null,
      scanner: obj.scanner || 'CI-SAST-CSV',
      filePath: obj.filePath || null,
      slaDueDate: obj.slaDueDate || null,
      sonatypeIqReport: obj.sonatypeIqReport || null,
      notes: obj.notes || ''
    });
  }

  return { rows, warnings };
}

export function parseCiCsvFile(csvPath) {
  const text = fs.readFileSync(csvPath, 'utf8');
  return parseCiCsv(text);
}

export function groupByRepo(rows) {
  const map = new Map();
  for (const row of rows) {
    if (!map.has(row.repoUrl)) {
      map.set(row.repoUrl, []);
    }
    map.get(row.repoUrl).push(row);
  }
  return map;
}

function escapeCsvCell(val) {
  const s = val == null ? '' : String(val);
  if (/[",\r\n]/.test(s)) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

export function writePortfolioReport(outDir, records) {
  fs.mkdirSync(outDir, { recursive: true });
  const columns = [
    'github_url',
    'cve_id',
    'status',
    'ecosystem',
    'package',
    'installed_version',
    'target_version',
    'reachability',
    'remediation_track',
    'branch',
    'pr_ready',
    'evidence_path',
    'vex_path',
    'proposal_path',
    'sonatype_iq_report'
  ];

  const lines = [columns.join(',')];
  for (const r of records) {
    lines.push(
      [
        r.repoUrl,
        r.cveId,
        r.status,
        r.ecosystem,
        r.packageKey || '',
        r.installedVersion || '',
        r.targetVersion || '',
        r.reachability || '',
        r.track || '',
        r.branch || '',
        r.prReady ? 'YES' : 'NO',
        r.evidencePath || '',
        r.vexPath || '',
        r.proposalPath || '',
        r.sonatypeIqReport || ''
      ]
        .map(escapeCsvCell)
        .join(',')
    );
  }

  const csvPath = path.join(outDir, 'portfolio-report.csv');
  fs.writeFileSync(csvPath, lines.join('\n') + '\n', 'utf8');

  const counts = records.reduce((acc, r) => {
    acc[r.status] = (acc[r.status] || 0) + 1;
    return acc;
  }, {});

  const md = [
    '# FOSS Portfolio Remediation Summary',
    '',
    `- **Generated At:** ${new Date().toISOString()}`,
    `- **Total CVEs Processed:** ${records.length}`,
    ...Object.entries(counts).map(([k, v]) => `- **${k}:** ${v}`),
    '',
    '| Repository | CVE | Track | Status | Installed -> Target | Artifact |',
    '| :--- | :--- | :--- | :--- | :--- | :--- |',
    ...records.map((r) =>
      mdTableRow([
        r.repoUrl,
        r.cveId,
        r.track || '-',
        `**${r.status}**`,
        `${r.installedVersion || '-'} -> ${r.targetVersion || '-'}`,
        r.vexPath || r.proposalPath || r.evidencePath || '-'
      ])
    ),
    ''
  ].join('\n');

  const summaryPath = path.join(outDir, 'PORTFOLIO_SUMMARY.md');
  fs.writeFileSync(summaryPath, normalizeMarkdown(md), 'utf8');

  return { csvPath, summaryPath };
}
