import fs from 'node:fs';
import path from 'node:path';
import { mdTableRow, normalizeMarkdown } from './markdown-lint.mjs';
import { compactFieldKey, normalizeFieldKey } from './payload-adapter.mjs';

const HEADER_ALIASES = {
  repoUrl: ['github_url', 'repo_url', 'repository_url', 'repository', 'repo', 'url', 'git_url', 'git_repo_url'],
  applicationId: ['application_id', 'app_id', 'iq_application_id', 'iq_app_id', 'public_id', 'sonatype_app_id'],
  cveId: ['cve_id', 'cve', 'cve_number', 'vulnerability_id', 'vuln_id', 'advisory_id'],
  branch: ['branch', 'git_branch', 'target_branch', 'default_branch'],
  subpath: ['subpath', 'sub_path', 'module_dir', 'module_path', 'subdir', 'working_dir'],
  orgUnit: ['org_unit', 'organization', 'org', 'bu', 'business_unit', 'division'],
  valueStream: ['value_stream', 'valuestream', 'value_stream_name'],
  ownerTeam: ['owner_team', 'team', 'squad', 'owner'],
  region: ['region', 'country', 'hub', 'geo', 'location'],
  legalEntity: ['legal_entity', 'entity', 'booking_entity'],
  jurisdictions: ['jurisdictions', 'regulatory_packs', 'regulations', 'compliance_packs'],
  tier: ['tier', 'criticality_tier', 'business_tier', 'or2_tier'],
  appName: ['app_name', 'application', 'service', 'service_name', 'app'],
  packageKey: ['package_key', 'package_name', 'package', 'dependency', 'component', 'purl'],
  installedVersion: ['installed_version', 'current_version', 'version'],
  fixedVersion: [
    'fixed_version',
    'fix_version',
    'patched_version',
    'suggested_version_change',
    'suggested_version',
    'recommended_version',
    'iq_suggested_version',
    'iq_recommended_version',
    'next_no_violations',
    'next_non_failing',
    'next_no_violations_version',
    'next_non_failing_version',
    'golden_version',
    'target_version'
  ],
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
  return normalizeFieldKey(h);
}

function mapCanonicalField(rawHeader) {
  const norm = normalizeHeader(rawHeader);
  const compact = compactFieldKey(rawHeader);
  for (const [canonical, aliases] of Object.entries(HEADER_ALIASES)) {
    if (aliases.includes(norm) || aliases.some((a) => compactFieldKey(a) === compact)) return canonical;
  }
  return norm;
}

/**
 * Auto-detects delimiter (`,` standard CSV, `;` European Excel CSV, `\t` TSV) from header line.
 */
function detectCsvDelimiter(cleanText) {
  const firstLine = cleanText.split(/\r?\n/, 1)[0] || '';
  const countOutsideQuotes = (delim) => {
    let n = 0;
    let inQ = false;
    for (let i = 0; i < firstLine.length; i++) {
      if (firstLine[i] === '"') inQ = !inQ;
      else if (!inQ && firstLine[i] === delim) n += 1;
    }
    return n;
  };
  const commas = countOutsideQuotes(',');
  const semis = countOutsideQuotes(';');
  const tabs = countOutsideQuotes('\t');
  if (commas > 0 && commas >= semis && commas >= tabs) return ',';
  if (tabs > commas && tabs >= semis) return '\t';
  if (semis > commas) return ';';
  return ',';
}

/**
 * RFC-4180 compliant delimiter-adaptive CSV/TSV tokenizer supporting quoted fields, embedded delimiters, and escaped quotes.
 */
function parseCsvRecords(text) {
  const clean = String(text || '').replace(/^\uFEFF/, '');
  const delimiter = detectCsvDelimiter(clean);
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
    } else if (ch === delimiter) {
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

/**
 * Parses a v3 minimal Organization Repository Catalog (CSV or JSON) requiring ONLY
 * `(git_repo_url, application_id)` — ZERO CVE IDs in input.
 * CVEs are discovered dynamically via build-time Sonatype IQ evaluation (or another equipped cyber skill).
 * Keyed uniquely by `application_id` so monorepos with multiple apps via `subpath` never collide.
 */
export function parseOrgRepoCatalog(rawText, { format = 'auto' } = {}) {
  const text = String(rawText || '').replace(/^\uFEFF/, '').trim();
  if (!text) return { apps: [], warnings: ['Org repo catalog is empty'] };

  const detectedFormat =
    format === 'auto' ? (text.startsWith('[') || text.startsWith('{') ? 'json' : 'csv') : format;
  const warnings = [];
  const rawItems = [];

  if (detectedFormat === 'json') {
    const parsed = JSON.parse(text);
    const list = Array.isArray(parsed) ? parsed : Array.isArray(parsed.applications) ? parsed.applications : Array.isArray(parsed.repos) ? parsed.repos : [];
    list.forEach((item, idx) => {
      rawItems.push({
        rowNumber: idx + 1,
        repoUrl: item.git_repo_url || item.repoUrl || item.github_url || item.repo_url || '',
        applicationId: item.application_id || item.applicationId || item.app_id || item.iq_application_id || '',
        appName: item.app_name || item.appName || null,
        branch: item.branch || item.default_branch || 'main',
        subpath: item.subpath || item.module_dir || null,
        orgUnit: item.org_unit || item.orgUnit || null,
        valueStream: item.value_stream || item.valueStream || null,
        ownerTeam: item.owner_team || item.ownerTeam || null,
        region: item.region || 'HK',
        legalEntity: item.legal_entity || item.legalEntity || null,
        jurisdictions: item.jurisdictions || item.regulatory_packs || null,
        tier: item.tier ?? 2
      });
    });
  } else {
    const records = parseCsvRecords(text);
    if (records.length < 2) {
      return { apps: [], warnings: ['Org repo catalog CSV contains no data rows'] };
    }
    const headers = records[0].map(mapCanonicalField);
    for (let i = 1; i < records.length; i++) {
      const raw = records[i];
      const obj = {};
      for (let c = 0; c < headers.length; c++) {
        obj[headers[c]] = raw[c] ?? '';
      }
      rawItems.push({
        rowNumber: i + 1,
        repoUrl: obj.repoUrl || '',
        applicationId: obj.applicationId || obj.appName || '',
        appName: obj.appName || null,
        branch: obj.branch || 'main',
        subpath: obj.subpath || null,
        orgUnit: obj.orgUnit || null,
        valueStream: obj.valueStream || null,
        ownerTeam: obj.ownerTeam || null,
        region: obj.region || 'HK',
        legalEntity: obj.legalEntity || null,
        jurisdictions: obj.jurisdictions || null,
        tier: obj.tier ? Number(obj.tier) : 2
      });
    }
  }

  const apps = [];
  const seenAppIds = new Set();
  for (const item of rawItems) {
    const repoUrl = String(item.repoUrl || '').trim();
    const applicationId = String(item.applicationId || '').trim();
    if (!repoUrl || !applicationId) {
      warnings.push(`Row ${item.rowNumber}: skipped because git_repo_url or application_id is missing`);
      continue;
    }
    const normId = applicationId.toLowerCase();
    if (seenAppIds.has(normId)) {
      warnings.push(`Row ${item.rowNumber}: duplicate application_id '${applicationId}' skipped`);
      continue;
    }
    seenAppIds.add(normId);
    const region = String(item.region || 'HK').trim().toUpperCase() || 'HK';
    const rawJur = Array.isArray(item.jurisdictions)
      ? item.jurisdictions
      : String(item.jurisdictions || '')
          .split(/[;,\s]+/)
          .map((s) => s.trim())
          .filter(Boolean);
    const jurisdictions = rawJur.length > 0 ? Array.from(new Set(['GLOBAL-CORE', ...rawJur])) : region === 'HK' ? ['GLOBAL-CORE', 'HK-HKMA'] : ['GLOBAL-CORE'];
    apps.push({
      rowNumber: item.rowNumber,
      repoUrl,
      applicationId,
      appName: item.appName || applicationId,
      branch: String(item.branch || 'main').trim() || 'main',
      subpath: item.subpath ? String(item.subpath).trim().replace(/\\/g, '/').replace(/^\/+|\/+$/g, '') : null,
      orgUnit: item.orgUnit || null,
      valueStream: item.valueStream ? String(item.valueStream).trim() || null : null,
      ownerTeam: item.ownerTeam || null,
      region,
      legalEntity: item.legalEntity || null,
      jurisdictions,
      tier: Number.isFinite(Number(item.tier)) && Number(item.tier) > 0 ? Number(item.tier) : 2
    });
  }
  return { apps, warnings };
}

export function parseOrgRepoCatalogFile(catalogPath) {
  const abs = path.resolve(catalogPath);
  const text = fs.readFileSync(abs, 'utf8');
  const format = abs.toLowerCase().endsWith('.json') ? 'json' : 'csv';
  return parseOrgRepoCatalog(text, { format });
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
