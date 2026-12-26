/**
 * Zero-Dependency Standards-Compliant Office Open XML (.xlsx) Workbook Exporter (v7.0)
 *
 * Emits multi-sheet Excel workbooks natively openable in Microsoft Excel, LibreOffice Calc,
 * and Google Sheets using ONLY Node.js built-in `node:zlib` (DEFLATE + CRC32 + ZIP) — 0 npm deps.
 *
 * Produces:
 *   - Per-repo `{repoSlug}-cve-breakdown.xlsx` (Repo Summary, CVE ID Breakdown, Tier 1/2/3 sheets)
 *   - Portfolio `EXECUTIVE_CVE_BREAKDOWN.xlsx` (Executive Summary, CVE ID Breakdown, Tier 1/2/3, App Rollup)
 */

import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { evaluateCisaSsvcDecision } from './ssvc-prioritizer.mjs';
import { TRACKS } from './state-machine.mjs';

// Precompute standard IEEE 802.3 CRC-32 lookup table
const CRC32_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let k = 0; k < 8; k++) {
    c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  }
  CRC32_TABLE[i] = c >>> 0;
}

function crc32(buf) {
  if (typeof zlib.crc32 === 'function') return zlib.crc32(buf) >>> 0;
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    crc = CRC32_TABLE[(crc ^ buf[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function xmlEscape(val) {
  return String(val ?? '')
    .replace(/[\x00-\x08\x0B\x0C\x0E-\x1F]/g, '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function colIndexToLetter(idx) {
  let n = idx + 1;
  let out = '';
  while (n > 0) {
    const rem = (n - 1) % 26;
    out = String.fromCharCode(65 + rem) + out;
    n = Math.floor((n - 1) / 26);
  }
  return out;
}

function sanitizeSheetName(name, fallback = 'Sheet') {
  const cleaned = String(name || fallback)
    .replace(/[\\/*?:[\]]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 31);
  return cleaned || fallback;
}

function buildZipBuffer(entries) {
  const localChunks = [];
  const centralChunks = [];
  let offset = 0;

  for (const entry of entries) {
    const nameBuf = Buffer.from(entry.name, 'utf8');
    const rawBuf = Buffer.isBuffer(entry.data) ? entry.data : Buffer.from(String(entry.data), 'utf8');
    const compBuf = zlib.deflateRawSync(rawBuf, { level: 6 });
    const crc = crc32(rawBuf);

    // Local File Header (30 bytes + name)
    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0);
    lh.writeUInt16LE(20, 4);      // version needed
    lh.writeUInt16LE(0x0800, 6);  // UTF-8 flag
    lh.writeUInt16LE(8, 8);       // DEFLATE
    lh.writeUInt16LE(0, 10);      // mod time
    lh.writeUInt16LE(0, 12);      // mod date
    lh.writeUInt32LE(crc, 14);
    lh.writeUInt32LE(compBuf.length, 18);
    lh.writeUInt32LE(rawBuf.length, 22);
    lh.writeUInt16LE(nameBuf.length, 26);
    lh.writeUInt16LE(0, 28);

    localChunks.push(lh, nameBuf, compBuf);

    // Central Directory Header (46 bytes + name)
    const ch = Buffer.alloc(46);
    ch.writeUInt32LE(0x02014b50, 0);
    ch.writeUInt16LE(20, 4);      // version made by
    ch.writeUInt16LE(20, 6);      // version needed
    ch.writeUInt16LE(0x0800, 8);  // UTF-8 flag
    ch.writeUInt16LE(8, 10);      // DEFLATE
    ch.writeUInt16LE(0, 12);
    ch.writeUInt16LE(0, 14);
    ch.writeUInt32LE(crc, 16);
    ch.writeUInt32LE(compBuf.length, 20);
    ch.writeUInt32LE(rawBuf.length, 24);
    ch.writeUInt16LE(nameBuf.length, 28);
    ch.writeUInt16LE(0, 30);
    ch.writeUInt16LE(0, 32);
    ch.writeUInt16LE(0, 34);
    ch.writeUInt16LE(0, 36);
    ch.writeUInt32LE(0, 38);
    ch.writeUInt32LE(offset, 42);

    centralChunks.push(ch, nameBuf);
    offset += lh.length + nameBuf.length + compBuf.length;
  }

  const centralDirBuf = Buffer.concat(centralChunks);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralDirBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localChunks, centralDirBuf, eocd]);
}

function buildWorksheetXml(columns, rows) {
  const safeCols = Array.isArray(columns) && columns.length > 0 ? columns : [{ header: 'Value', key: 'value', width: 24 }];
  const safeRows = Array.isArray(rows) ? rows : [];

  // Compute smart column widths bounded between 12 and 54 chars
  const widths = safeCols.map((col) => {
    if (col.width && Number.isFinite(Number(col.width))) return Number(col.width);
    let maxLen = String(col.header || col.key || '').length + 3;
    for (const r of safeRows.slice(0, 200)) {
      const valStr = String(r?.[col.key] ?? '');
      maxLen = Math.max(maxLen, Math.min(54, valStr.length + 2));
    }
    return Math.max(12, Math.min(54, maxLen));
  });

  const colsXml = widths
    .map((w, i) => `<col min="${i + 1}" max="${i + 1}" width="${w}" customWidth="1"/>`)
    .join('');

  const lastColLetter = colIndexToLetter(safeCols.length - 1);
  const lastRowNum = Math.max(1, safeRows.length + 1);
  const dimRef = `A1:${lastColLetter}${lastRowNum}`;

  const rowXmls = [];

  // Header row (style s="1" = bold navy header with white text)
  const headerCells = safeCols
    .map((col, ci) => {
      const ref = `${colIndexToLetter(ci)}1`;
      return `<c r="${ref}" t="inlineStr" s="1"><is><t>${xmlEscape(col.header || col.key)}</t></is></c>`;
    })
    .join('');
  rowXmls.push(`<row r="1" ht="22" customHeight="1">${headerCells}</row>`);

  // Data rows (style s="2" for wrapped data cells)
  for (let ri = 0; ri < safeRows.length; ri++) {
    const rNum = ri + 2;
    const rowObj = safeRows[ri] || {};
    const cells = safeCols
      .map((col, ci) => {
        const ref = `${colIndexToLetter(ci)}${rNum}`;
        const raw = rowObj[col.key];
        if (raw === null || raw === undefined || raw === '') {
          return `<c r="${ref}" t="inlineStr" s="2"><is><t></t></is></c>`;
        }
        if (typeof raw === 'number' && Number.isFinite(raw)) {
          return `<c r="${ref}" s="2"><v>${raw}</v></c>`;
        }
        return `<c r="${ref}" t="inlineStr" s="2"><is><t>${xmlEscape(raw)}</t></is></c>`;
      })
      .join('');
    rowXmls.push(`<row r="${rNum}">${cells}</row>`);
  }

  return [
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
    '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">',
    `<dimension ref="${dimRef}"/>`,
    '<sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews>',
    '<sheetFormatPr defaultRowHeight="18"/>',
    `<cols>${colsXml}</cols>`,
    `<sheetData>${rowXmls.join('')}</sheetData>`,
    `<autoFilter ref="${dimRef}"/>`,
    '</worksheet>'
  ].join('');
}

const STYLES_XML = [
  '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
  '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">',
  '<fonts count="2">',
  '<font><sz val="10"/><name val="Calibri"/></font>',
  '<font><b/><sz val="10"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font>',
  '</fonts>',
  '<fills count="3">',
  '<fill><patternFill patternType="none"/></fill>',
  '<fill><patternFill patternType="gray125"/></fill>',
  '<fill><patternFill patternType="solid"><fgColor rgb="FF1B365D"/><bgColor indexed="64"/></patternFill></fill>',
  '</fills>',
  '<borders count="2">',
  '<border><left/><right/><top/><bottom/><diagonal/></border>',
  '<border><left style="thin"><color rgb="FFD9E1F2"/></left><right style="thin"><color rgb="FFD9E1F2"/></right><top style="thin"><color rgb="FFD9E1F2"/></top><bottom style="thin"><color rgb="FFD9E1F2"/></bottom><diagonal/></border>',
  '</borders>',
  '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>',
  '<cellXfs count="3">',
  '<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>',
  '<xf numFmtId="0" fontId="1" fillId="2" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="center" wrapText="1"/></xf>',
  '<xf numFmtId="0" fontId="0" fillId="0" borderId="1" xfId="0" applyBorder="1" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf>',
  '</cellXfs>',
  '</styleSheet>'
].join('');

/**
 * Writes a valid multi-sheet `.xlsx` Excel workbook with frozen header rows and auto-filters.
 */
export function writeXlsxWorkbook(outPath, sheets = []) {
  const safeSheets = (Array.isArray(sheets) && sheets.length > 0 ? sheets : [{ name: 'Summary', columns: [{ header: 'Status', key: 'status' }], rows: [] }]).map(
    (s, idx) => ({
      id: idx + 1,
      name: sanitizeSheetName(s.name, `Sheet${idx + 1}`),
      columns: s.columns || [],
      rows: s.rows || []
    })
  );

  // Deduplicate sheet names cleanly (Excel forbids duplicate tab names)
  const seenNames = new Set();
  for (const s of safeSheets) {
    let candidate = s.name;
    let n = 2;
    while (seenNames.has(candidate.toLowerCase())) {
      candidate = `${s.name.slice(0, 27)}_${n++}`;
    }
    s.name = candidate;
    seenNames.add(candidate.toLowerCase());
  }

  const contentTypeOverrides = safeSheets
    .map((s) => `<Override PartName="/xl/worksheets/sheet${s.id}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>`)
    .join('');

  const contentTypesXml = [
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
    '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">',
    '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>',
    '<Default Extension="xml" ContentType="application/xml"/>',
    '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>',
    '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>',
    contentTypeOverrides,
    '</Types>'
  ].join('');

  const rootRelsXml = [
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">',
    '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>',
    '</Relationships>'
  ].join('');

  const workbookSheetsXml = safeSheets
    .map((s) => `<sheet name="${xmlEscape(s.name)}" sheetId="${s.id}" r:id="rId${s.id}"/>`)
    .join('');
  const workbookXml = [
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
    '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">',
    `<sheets>${workbookSheetsXml}</sheets>`,
    '</workbook>'
  ].join('');

  const wbRelsXml = [
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">',
    ...safeSheets.map(
      (s) =>
        `<Relationship Id="rId${s.id}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet${s.id}.xml"/>`
    ),
    `<Relationship Id="rId${safeSheets.length + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>`,
    '</Relationships>'
  ].join('');

  const zipEntries = [
    { name: '[Content_Types].xml', data: contentTypesXml },
    { name: '_rels/.rels', data: rootRelsXml },
    { name: 'xl/workbook.xml', data: workbookXml },
    { name: 'xl/_rels/workbook.xml.rels', data: wbRelsXml },
    { name: 'xl/styles.xml', data: STYLES_XML },
    ...safeSheets.map((s) => ({
      name: `xl/worksheets/sheet${s.id}.xml`,
      data: buildWorksheetXml(s.columns, s.rows)
    }))
  ];

  const zipBuf = buildZipBuffer(zipEntries);
  const absOut = path.resolve(outPath);
  fs.mkdirSync(path.dirname(absOut), { recursive: true });
  fs.writeFileSync(absOut, zipBuf);

  return {
    outPath: absOut,
    sheetNames: safeSheets.map((s) => s.name),
    totalRows: safeSheets.reduce((sum, s) => sum + s.rows.length, 0),
    bytes: zipBuf.length
  };
}

/**
 * Non-blocking async OOXML `.xlsx` writer offloading ZIP DEFLATE onto Node's libuv threadpool
 * (`zlib.deflateRaw`) so concurrent Lane 4 workbook exports never block the event loop.
 */
export async function writeXlsxWorkbookAsync(outPath, sheets = []) {
  const safeSheets = (sheets || []).map((s, idx) => ({
    id: idx + 1,
    name: sanitizeSheetName(s.name, `Sheet${idx + 1}`),
    columns: s.columns || [],
    rows: s.rows || []
  }));
  if (safeSheets.length === 0) {
    safeSheets.push({ id: 1, name: 'Summary', columns: ['Metric', 'Value'], rows: [['Status', 'Empty']] });
  }
  const contentTypesXml = [
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
    '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">',
    '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>',
    '<Default Extension="xml" ContentType="application/xml"/>',
    '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>',
    '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>',
    ...safeSheets.map(
      (s) =>
        `<Override PartName="/xl/worksheets/sheet${s.id}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>`
    ),
    '</Types>'
  ].join('');
  const rootRelsXml = [
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">',
    '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>',
    '</Relationships>'
  ].join('');
  const workbookXml = [
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
    '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">',
    '<sheets>',
    ...safeSheets.map((s) => `<sheet name="${xmlEscape(s.name)}" sheetId="${s.id}" r:id="rId${s.id}"/>`),
    '</sheets></workbook>'
  ].join('');
  const wbRelsXml = [
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">',
    ...safeSheets.map(
      (s) =>
        `<Relationship Id="rId${s.id}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet${s.id}.xml"/>`
    ),
    `<Relationship Id="rId${safeSheets.length + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>`,
    '</Relationships>'
  ].join('');
  const zipEntries = [
    { name: '[Content_Types].xml', data: contentTypesXml },
    { name: '_rels/.rels', data: rootRelsXml },
    { name: 'xl/workbook.xml', data: workbookXml },
    { name: 'xl/_rels/workbook.xml.rels', data: wbRelsXml },
    { name: 'xl/styles.xml', data: STYLES_XML },
    ...safeSheets.map((s) => ({
      name: `xl/worksheets/sheet${s.id}.xml`,
      data: buildWorksheetXml(s.columns, s.rows)
    }))
  ];
  const deflated = await Promise.all(
    zipEntries.map(
      (entry) =>
        new Promise((resolve, reject) => {
          const nameBuf = Buffer.from(entry.name, 'utf8');
          const rawBuf = Buffer.isBuffer(entry.data) ? entry.data : Buffer.from(String(entry.data), 'utf8');
          const crc = crc32(rawBuf);
          zlib.deflateRaw(rawBuf, { level: 6 }, (err, compBuf) => {
            if (err) reject(err);
            else resolve({ nameBuf, rawBuf, compBuf, crc });
          });
        })
    )
  );
  const localChunks = [];
  const centralChunks = [];
  let offset = 0;
  for (const { nameBuf, rawBuf, compBuf, crc } of deflated) {
    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0);
    lh.writeUInt16LE(20, 4);
    lh.writeUInt16LE(0x0800, 6);
    lh.writeUInt16LE(8, 8);
    lh.writeUInt16LE(0, 10);
    lh.writeUInt16LE(0, 12);
    lh.writeUInt32LE(crc, 14);
    lh.writeUInt32LE(compBuf.length, 18);
    lh.writeUInt32LE(rawBuf.length, 22);
    lh.writeUInt16LE(nameBuf.length, 26);
    lh.writeUInt16LE(0, 28);
    localChunks.push(lh, nameBuf, compBuf);
    const ch = Buffer.alloc(46);
    ch.writeUInt32LE(0x02014b50, 0);
    ch.writeUInt16LE(20, 4);
    ch.writeUInt16LE(20, 6);
    ch.writeUInt16LE(0x0800, 8);
    ch.writeUInt16LE(8, 10);
    ch.writeUInt16LE(0, 12);
    ch.writeUInt16LE(0, 14);
    ch.writeUInt32LE(crc, 16);
    ch.writeUInt32LE(compBuf.length, 20);
    ch.writeUInt32LE(rawBuf.length, 24);
    ch.writeUInt16LE(nameBuf.length, 28);
    ch.writeUInt16LE(0, 30);
    ch.writeUInt16LE(0, 32);
    ch.writeUInt16LE(0, 34);
    ch.writeUInt16LE(0, 36);
    ch.writeUInt32LE(0, 38);
    ch.writeUInt32LE(offset, 42);
    centralChunks.push(ch, nameBuf);
    offset += lh.length + nameBuf.length + compBuf.length;
  }
  const centralSize = centralChunks.reduce((acc, b) => acc + b.length, 0);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(deflated.length, 8);
  eocd.writeUInt16LE(deflated.length, 10);
  eocd.writeUInt32LE(centralSize, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);
  const zipBuf = Buffer.concat([...localChunks, ...centralChunks, eocd]);
  const absOut = path.resolve(outPath);
  await fs.promises.mkdir(path.dirname(absOut), { recursive: true });
  await fs.promises.writeFile(absOut, zipBuf);
  return {
    outPath: absOut,
    sheetNames: safeSheets.map((s) => s.name),
    totalRows: safeSheets.reduce((sum, s) => sum + s.rows.length, 0),
    bytes: zipBuf.length
  };
}

/**
 * Lightweight zero-dependency ZIP inspector for verifying `.xlsx` archive structure & sheet contents.
 */
export function inspectXlsxZipEntries(xlsxPath) {
  const buf = fs.readFileSync(path.resolve(xlsxPath));
  if (buf.length < 22 || buf.readUInt32LE(0) !== 0x04034b50) {
    throw new Error('Not a valid ZIP/XLSX archive (missing PK local file header signature).');
  }
  const entries = {};
  let pos = 0;
  while (pos + 30 <= buf.length && buf.readUInt32LE(pos) === 0x04034b50) {
    const method = buf.readUInt16LE(pos + 8);
    const compSize = buf.readUInt32LE(pos + 18);
    const nameLen = buf.readUInt16LE(pos + 26);
    const extraLen = buf.readUInt16LE(pos + 28);
    const name = buf.subarray(pos + 30, pos + 30 + nameLen).toString('utf8');
    const dataStart = pos + 30 + nameLen + extraLen;
    const compData = buf.subarray(dataStart, dataStart + compSize);
    const rawData = method === 8 ? zlib.inflateRawSync(compData) : compData;
    entries[name] = rawData.toString('utf8');
    pos = dataStart + compSize;
  }
  return entries;
}

/**
 * Maps any CVE finding deterministically to the 3 PR-Ready Remediation Tiers.
 */
export function sanitizeValidFindings(findings = []) {
  if (!Array.isArray(findings)) return [];
  const valid = [];
  for (const raw of findings) {
    if (!raw || typeof raw !== 'object') continue;
    const rawId = String(raw.cveId || raw.findingId || '').trim();
    const rawPkg = String(raw.packageKey || raw.resourceKey || '').trim();
    const hasRealId = Boolean(rawId && rawId !== '-' && rawId.toUpperCase() !== 'UNKNOWN' && rawId.toUpperCase() !== 'NONE' && rawId.toUpperCase() !== 'N/A');
    const hasRealPkg = Boolean(rawPkg && rawPkg !== '-' && rawPkg.toUpperCase() !== 'UNKNOWN' && rawPkg.toUpperCase() !== 'NONE' && rawPkg.toUpperCase() !== 'N/A');
    if (!hasRealId && !hasRealPkg) continue;
    if (!hasRealId) continue;
    valid.push(raw);
  }
  return valid;
}

export function classifyRemediationTier(finding = {}) {
  const track = String(finding?.track || '').toUpperCase();
  const status = String(finding?.status || finding?.phase || '').toUpperCase();
  if (
    track === TRACKS.DEAD_DEPENDENCY_REMOVAL ||
    track === TRACKS.MINOR_OR_PATCH_UPGRADE ||
    track === TRACKS.OPENVEX_NOT_AFFECTED ||
    track === 'MINOR_UPGRADE' ||
    track === 'PATCH_UPGRADE' ||
    track === 'SUBSUMED_BY_PARENT_UPGRADE' ||
    track === 'QUICK_WIN' ||
    status === 'SUBSUMED_BY_PARENT_UPGRADE' ||
    Boolean(finding?.bomContext?.subsumedByParent)
  ) {
    return { tierNumber: 1, tierCode: 'TIER_1', tierLabel: 'Tier 1 — Quick Wins' };
  }
  if (track === TRACKS.MAJOR_UPGRADE_DEEP_DIVE || track === 'MAJOR_UPGRADE') {
    return { tierNumber: 2, tierCode: 'TIER_2', tierLabel: 'Tier 2 — Track D Major' };
  }
  // Safety net: if track was omitted/aliased but installedVersion -> targetVersion is clearly same-major, route to Tier 1!
  if (
    !track &&
    finding?.installedVersion &&
    finding?.targetVersion &&
    /^\d/.test(String(finding.installedVersion)) &&
    /^\d/.test(String(finding.targetVersion))
  ) {
    const instMaj = Number.parseInt(String(finding.installedVersion).split('.')[0], 10);
    const tgtMaj = Number.parseInt(String(finding.targetVersion).split('.')[0], 10);
    if (!Number.isNaN(instMaj) && !Number.isNaN(tgtMaj) && instMaj === tgtMaj) {
      return { tierNumber: 1, tierCode: 'TIER_1', tierLabel: 'Tier 1 — Quick Wins' };
    }
  }
  return { tierNumber: 3, tierCode: 'TIER_3', tierLabel: 'Tier 3 — Track E No-Fix/EOL' };
}

export function inferDependencyTypeLabel(finding = {}) {
  if (finding?.bomContext?.isBomOrParent || finding?.bomRole?.isBomOrParent) {
    return finding?.bomContext?.role || finding?.bomRole?.role || 'PARENT_BOM';
  }
  if (finding?.track === TRACKS.DEAD_DEPENDENCY_REMOVAL) return 'Dead / Unused';
  if (finding?.direct === true || finding?.iqDetail?.directDependency === true) return 'Direct';
  if (finding?.direct === false || finding?.iqDetail?.directDependency === false) return 'Transitive';
  return 'Direct / Manifest';
}

export function inferUpgradeTypeLabel(finding = {}) {
  const track = String(finding?.track || '').toUpperCase();
  if (track === TRACKS.DEAD_DEPENDENCY_REMOVAL) return 'Remove (Dead Dependency)';
  if (track === TRACKS.MINOR_OR_PATCH_UPGRADE) return 'Upgrade (Minor / Patch)';
  if (track === TRACKS.OPENVEX_NOT_AFFECTED) return 'OpenVEX Attestation (0 Edits)';
  if (track === TRACKS.MAJOR_UPGRADE_DEEP_DIVE) return 'Upgrade (Major)';
  return 'No-Fix / EOL (Remove or Replace)';
}

function normalizeFindingForExcel(f, ctx = {}) {
  const tier = classifyRemediationTier(f);
  const ssvcDecision =
    f.ssvcDecision ||
    evaluateCisaSsvcDecision({
      kev: Boolean(f.kev || f.advisoryInfo?.kev),
      epss: f.epss ?? f.advisoryInfo?.epss ?? null,
      cvss: f.cvss ?? f.advisoryInfo?.cvss ?? f.iqDetail?.cvss ?? null,
      severity: f.severity,
      cweId: f.cwe || f.cweId || f.iqDetail?.cwe || null,
      reachability: typeof f.reachability === 'object' ? f.reachability?.status : f.reachability,
      appTier: ctx.appTier ?? 2,
      cleared: Boolean(f.cleared)
    }).decision;
  const fromVer = f.installedVersion || '-';
  const toVer = f.track === TRACKS.DEAD_DEPENDENCY_REMOVAL ? 'REMOVED' : f.targetVersion || 'N/A (Proposal)';
  const changeStr = f.track === TRACKS.OPENVEX_NOT_AFFECTED ? `${fromVer} (Unchanged — OpenVEX)` : `${fromVer} -> ${toVer}`;
  const reachStr = typeof f.reachability === 'object' ? f.reachability?.status || 'UNKNOWN' : f.reachability || 'UNKNOWN';
  const epssVal = f.epss ?? f.advisoryInfo?.epss;
  const nr = f.detail?.nexusReconciliation || f.nexusReconciliation || {};
  const isExternalOnly = Boolean(
    !f.targetVersion &&
      (f.externalFixRecordOnly ||
        nr.externalFixRecordOnly ||
        f.externalLatestMinorVersion ||
        f.externalLatestMajorVersion ||
        nr.externalLatestMinorVersion ||
        nr.externalLatestMajorVersion ||
        (f.track === TRACKS.NO_FIX_REMEDIATION_PLAN && (f.externalFixVersion || nr.externalFixVersion)))
  );
  const iqMinFixVersion =
    f.iqMinFixVersion ||
    nr.iqMinFixVersion ||
    nr.advisoryMinRequirement ||
    f.iqDetail?.recommendedVersions?.minFixVersion ||
    f.iqSuggestedVersionChange ||
    f.iqDetail?.suggestedVersionChange ||
    f.iqDetail?.recommendedVersions?.suggestedVersionChange ||
    '';
  const internalLatestMinorVersion =
    f.internalLatestMinorVersion || nr.internalLatestMinorVersion || nr.latestInternalSameMajorVersion || '';
  const internalLatestMajorVersion =
    f.internalLatestMajorVersion || nr.internalLatestMajorVersion || '';
  const externalLatestMinorVersion = isExternalOnly
    ? f.externalLatestMinorVersion || nr.externalLatestMinorVersion || ''
    : '';
  const externalLatestMajorVersion = isExternalOnly
    ? f.externalLatestMajorVersion || nr.externalLatestMajorVersion || ''
    : '';
  const externalMinorPackageUrl = isExternalOnly
    ? f.externalMinorPackageUrl || nr.externalMinorPackageUrl || ''
    : '';
  const externalMajorPackageUrl = isExternalOnly
    ? f.externalMajorPackageUrl || nr.externalMajorPackageUrl || ''
    : '';
  const externalTierCategory = isExternalOnly
    ? f.externalTierCategory || nr.externalTierCategory || (externalLatestMinorVersion ? 'EXTERNAL_QUICK_WIN' : externalLatestMajorVersion ? 'EXTERNAL_TRACK_D_MAJOR' : 'EXTERNAL_TRACK_E_NOFIX_EOL')
    : 'NONE';
  const reasoningArr = Array.isArray(f.triageReasoning)
    ? f.triageReasoning
    : Array.isArray(nr.triageReasoning)
      ? nr.triageReasoning
      : [];
  const triageReasoningSummary =
    reasoningArr.length > 0
      ? reasoningArr.map((r) => `[${r.stage}: ${r.decision}] ${r.detail}`).join(' | ')
      : nr.note || '';

  return {
    cveId: String(f.cveId || f.findingId || 'UNKNOWN').toUpperCase(),
    repoSlug: ctx.repoSlug || f.repoSlug || f.appName || '-',
    application: ctx.appName || f.appName || f.applicationId || '-',
    ecosystem: ctx.ecosystem || f.ecosystem || 'unknown',
    tier: tier.tierLabel,
    tierNumber: tier.tierNumber,
    track: f.track || '-',
    packageFqn: f.packageKey || f.resourceKey || '-',
    depType: inferDependencyTypeLabel(f),
    upgradeType: inferUpgradeTypeLabel(f),
    fromVersion: fromVer,
    iqMinFixVersion,
    internalLatestMinorVersion,
    internalLatestMajorVersion,
    externalLatestMinorVersion,
    externalLatestMajorVersion,
    externalMinorPackageUrl,
    externalMajorPackageUrl,
    externalTierCategory,
    isExternalOnly,
    toVersion: toVer,
    change: changeStr,
    severity: String(f.severity || 'UNKNOWN').toUpperCase(),
    cvss: f.cvss ?? f.advisoryInfo?.cvss ?? f.iqDetail?.cvss ?? '',
    ssvcDecision,
    kev: Boolean(f.kev || f.advisoryInfo?.kev) ? 'YES' : 'NO',
    epssPct: epssVal != null && Number.isFinite(Number(epssVal)) ? Number((Number(epssVal) * 100).toFixed(2)) : '',
    reachability: reachStr,
    status: f.status || f.phase || (f.cleared ? 'CLEARED' : 'OPEN'),
    cleared: f.cleared ? 'YES' : 'NO',
    buildStatus: f.tierBuildStatus || ctx.buildStatus || '-',
    prReady: f.prReady ? 'YES' : 'NO',
    externalFixVersion: isExternalOnly ? f.externalFixVersion || nr.externalFixVersion || externalLatestMinorVersion || externalLatestMajorVersion || '' : '',
    externalFixUrl: isExternalOnly ? f.externalFixUrl || nr.externalFixUrl || externalMinorPackageUrl || externalMajorPackageUrl || '' : '',
    iqReportUrl: f.iqReportUrl || f.sonatypeIqReport || ctx.iqReportUrl || '',
    triageReasoningSummary,
    nextStep: f.plainEnglishSummary || f.recommendedAction || ''
  };
}

const CVE_BREAKDOWN_COLUMNS = [
  { header: 'CVE ID', key: 'cveId', width: 18 },
  { header: 'Repo Slug', key: 'repoSlug', width: 24 },
  { header: 'Application', key: 'application', width: 24 },
  { header: 'Ecosystem', key: 'ecosystem', width: 14 },
  { header: 'Remediation Tier', key: 'tier', width: 26 },
  { header: 'Track', key: 'track', width: 26 },
  { header: 'Fully Qualified Package Name', key: 'packageFqn', width: 38 },
  { header: 'Type', key: 'depType', width: 18 },
  { header: 'Upgrade', key: 'upgradeType', width: 28 },
  { header: 'Installed Version', key: 'fromVersion', width: 16 },
  { header: 'IQ Advisory Target Fixed', key: 'iqMinFixVersion', width: 20 },
  { header: 'Latest Minor (Internal)', key: 'internalLatestMinorVersion', width: 20 },
  { header: 'Latest Major (Internal)', key: 'internalLatestMajorVersion', width: 20 },
  { header: 'Latest Minor (External)', key: 'externalLatestMinorVersion', width: 20 },
  { header: 'Latest Major (External)', key: 'externalLatestMajorVersion', width: 20 },
  { header: 'External Minor URL (Record-Only)', key: 'externalMinorPackageUrl', width: 44 },
  { header: 'External Major URL (Record-Only)', key: 'externalMajorPackageUrl', width: 44 },
  { header: 'External Tier Category', key: 'externalTierCategory', width: 26 },
  { header: 'To Version', key: 'toVersion', width: 18 },
  { header: 'Change (From -> To)', key: 'change', width: 26 },
  { header: 'Severity', key: 'severity', width: 12 },
  { header: 'CVSS', key: 'cvss', width: 8 },
  { header: 'SSVC', key: 'ssvcDecision', width: 13 },
  { header: 'CISA KEV', key: 'kev', width: 10 },
  { header: 'EPSS %', key: 'epssPct', width: 10 },
  { header: 'Reachability', key: 'reachability', width: 20 },
  { header: 'Status', key: 'status', width: 24 },
  { header: 'Cleared', key: 'cleared', width: 10 },
  { header: 'Build Status', key: 'buildStatus', width: 28 },
  { header: 'PR Ready', key: 'prReady', width: 10 },
  { header: 'External Fix Version (Record-Only)', key: 'externalFixVersion', width: 28 },
  { header: 'External Fix URL (Record-Only)', key: 'externalFixUrl', width: 44 },
  { header: 'Sonatype IQ Report URL', key: 'iqReportUrl', width: 34 },
  { header: 'Harness Triage Reasoning', key: 'triageReasoningSummary', width: 52 },
  { header: 'Developer Next Step', key: 'nextStep', width: 48 }
];

/**
 * Writes the per-repository Excel workbook `{repoSlug}-cve-breakdown.xlsx`.
 */
export function exportRepoCveBreakdownExcel(
  outPath,
  {
    repoSlug = 'repo',
    gitRepoUrl = '',
    appName = repoSlug,
    ecosystem = 'unknown',
    branch = 'main',
    snapshotDate = new Date().toISOString().slice(0, 10),
    iqReportUrl = '',
    iqSourceFindingsCount = null,
    tiers = {},
    findings = []
  } = {}
) {
  const cleanFindings = sanitizeValidFindings(findings);
  const rows = cleanFindings.map((f) =>
    normalizeFindingForExcel(f, {
      repoSlug,
      appName,
      ecosystem,
      iqReportUrl,
      buildStatus:
        classifyRemediationTier(f).tierNumber === 1
          ? tiers.tier1?.buildStatus
          : classifyRemediationTier(f).tierNumber === 2
            ? tiers.tier2?.buildStatus
            : tiers.tier3?.buildStatus
    })
  );
  const t1Rows = rows.filter((r) => r.tierNumber === 1);
  const t2Rows = rows.filter((r) => r.tierNumber === 2);
  const t3Rows = rows.filter((r) => r.tierNumber === 3);
  const qwExtRows = rows.filter((r) => r.isExternalOnly && r.externalTierCategory === 'EXTERNAL_QUICK_WIN');
  const tdExtRows = rows.filter((r) => r.isExternalOnly && r.externalTierCategory === 'EXTERNAL_TRACK_D_MAJOR');

  const summaryRows = [
    { metric: 'Repository Slug', value: repoSlug, detail: gitRepoUrl || '-' },
    { metric: 'Ecosystem / Branch', value: `${ecosystem} (${branch})`, detail: `Snapshot Date: ${snapshotDate}` },
    ...(iqReportUrl
      ? [{ metric: 'Corresponding Sonatype IQ Report', value: iqSourceFindingsCount != null ? `${iqSourceFindingsCount} IQ finding(s)` : rows.length === 0 ? 'No findings' : `${rows.length} finding(s)`, detail: iqReportUrl }]
      : []),
    { metric: 'Total CVEs Analyzed (Preserved)', value: rows.length === 0 ? 'No findings' : rows.length, detail: rows.length === 0 ? 'Clean repository — 0 findings detected' : `Cleared: ${rows.filter((r) => r.cleared === 'YES').length} | Open: ${rows.filter((r) => r.cleared !== 'YES').length}` },
    { metric: 'Tier 1 — Quick Wins (Dead Removal + Minor/Patch + OpenVEX)', value: t1Rows.length, detail: `Build: ${tiers.tier1?.buildStatus || 'N/A'}${tiers.tier1?.buildExplanation ? ` — ${tiers.tier1.buildExplanation}` : ''} | Log: tier-1-build.log` },
    { metric: 'Tier 2 — Track D Major Upgrades (Includes Tier 1)', value: t2Rows.length, detail: `Build: ${tiers.tier2?.buildStatus || 'N/A'}${tiers.tier2?.buildExplanation ? ` — ${tiers.tier2.buildExplanation}` : ''} | Log: tier-2-build.log` },
    { metric: 'Tier 3 — Track E No-Fix / EOL (Includes Tier 1 ONLY; Excludes Tier 2)', value: t3Rows.length, detail: `Build: ${tiers.tier3?.buildStatus || 'N/A'}${tiers.tier3?.buildExplanation ? ` — ${tiers.tier3.buildExplanation}` : ''} | Log: tier-3-build.log` },
    { metric: 'quick-wins-external (External Minor/Patch — Record-Only)', value: qwExtRows.length, detail: 'Folder: quick-wins-external/ (NOT Applied; internal Nexus mirror onboarding)' },
    { metric: 'track-D-external (External Major Upgrades — Record-Only)', value: tdExtRows.length, detail: 'Folder: track-D-external/ (NOT Applied; internal Nexus mirror + Track D review)' },
    { metric: 'SSVC ACT / ATTEND Count', value: rows.filter((r) => r.ssvcDecision === 'ACT' || r.ssvcDecision === 'ATTEND').length, detail: `CISA KEV: ${rows.filter((r) => r.kev === 'YES').length}` }
  ];

  return writeXlsxWorkbook(outPath, [
    {
      name: 'Repo Summary',
      columns: [
        { header: 'Metric', key: 'metric', width: 48 },
        { header: 'Value', key: 'value', width: 22 },
        { header: 'Detail / Evidence', key: 'detail', width: 54 }
      ],
      rows: summaryRows
    },
    { name: 'CVE ID Breakdown', columns: CVE_BREAKDOWN_COLUMNS, rows },
    { name: 'Tier 1 Quick Wins', columns: CVE_BREAKDOWN_COLUMNS, rows: t1Rows },
    { name: 'Tier 2 Track D Major', columns: CVE_BREAKDOWN_COLUMNS, rows: t2Rows },
    { name: 'Tier 3 Track E No-Fix EOL', columns: CVE_BREAKDOWN_COLUMNS, rows: t3Rows },
    { name: 'quick-wins-external', columns: CVE_BREAKDOWN_COLUMNS, rows: qwExtRows },
    { name: 'track-D-external', columns: CVE_BREAKDOWN_COLUMNS, rows: tdExtRows }
  ]);
}

/**
 * Writes the Senior Executive Portfolio Excel workbook `EXECUTIVE_CVE_BREAKDOWN.xlsx`.
 */
export function exportExecutivePortfolioExcel(outPath, metrics = {}) {
  const apps = metrics.apps || [];
  const allRows = [];
  for (const app of apps) {
    for (const c of sanitizeValidFindings(app.cves || [])) {
      allRows.push(
        normalizeFindingForExcel(c, {
          repoSlug: app.repoSlug || app.appName || '-',
          appName: app.appName || app.applicationId || '-',
          ecosystem: app.ecosystem || 'unknown',
          buildStatus: app.buildStatus || '-',
          iqReportUrl: app.iqReportUrl || ''
        })
      );
    }
  }
  const t1Rows = allRows.filter((r) => r.tierNumber === 1);
  const t2Rows = allRows.filter((r) => r.tierNumber === 2);
  const t3Rows = allRows.filter((r) => r.tierNumber === 3);
  const qwExtRows = allRows.filter((r) => r.isExternalOnly && r.externalTierCategory === 'EXTERNAL_QUICK_WIN');
  const tdExtRows = allRows.filter((r) => r.isExternalOnly && r.externalTierCategory === 'EXTERNAL_TRACK_D_MAJOR');

  const buildVerifiedApps = apps.filter(
    (a) =>
      a.buildVerified === true ||
      a.buildStatus === 'BUILD_PASSED' ||
      a.buildStatus === 'BUILD_PASSED_AFTER_QUARANTINE_UNBLOCK' ||
      a.buildStatus === 'BUILD_PASSED_AFTER_AUTO_RECOVERY' ||
      a.buildStatus === 'BUILD_PASSED_PARTIAL_QUICK_WINS' ||
      a.buildStatus === 'BUILD_PASSED_AFTER_DYNAMIC_PIVOT'
  ).length;

  const execRows = [
    { kpi: 'Run ID / Timestamp', value: metrics.runId || '-', notes: metrics.timestamp || '' },
    { kpi: 'Applications Scanned', value: metrics.totalApps ?? apps.length, notes: `Completed: ${metrics.succeededApps ?? apps.length} | Failed: ${metrics.failedApps ?? 0}` },
    { kpi: 'Build-Verified Applications', value: `${buildVerifiedApps}/${metrics.totalApps ?? apps.length}`, notes: `${apps.length > 0 ? Math.round((buildVerifiedApps / apps.length) * 100) : 100}% verified via real native builds` },
    { kpi: 'Total CVE Findings (Distinct CVEs)', value: `${metrics.totalCves ?? allRows.length} (${metrics.uniqueDistinctCves ?? new Set(allRows.map((r) => r.cveId)).size})`, notes: `Shared cross-app CVEs: ${(metrics.sharedCves || []).length}` },
    { kpi: 'Cleared Vulnerabilities (%)', value: `${metrics.clearedTotal ?? 0} (${metrics.clearanceRatePct ?? 0}%)`, notes: `Remaining Open: ${metrics.remainingTotal ?? 0}` },
    { kpi: 'Remaining Critical / High', value: `${metrics.remainingByCriticality?.CRITICAL ?? 0}C / ${metrics.remainingByCriticality?.HIGH ?? 0}H`, notes: `SSVC ACT/ATTEND Open: ${allRows.filter((r) => r.cleared !== 'YES' && (r.ssvcDecision === 'ACT' || r.ssvcDecision === 'ATTEND')).length}` },
    { kpi: 'Tier 1 — Quick Wins (Dead Removal + Minor + OpenVEX)', value: t1Rows.length, notes: `Cleared: ${t1Rows.filter((r) => r.cleared === 'YES').length} | Immediate low-risk PR merge` },
    { kpi: 'Tier 2 — Track D Major Upgrades (Includes Tier 1)', value: t2Rows.length, notes: `Requires breaking-API review, retired-method fixes & SOTA tests` },
    { kpi: 'Tier 3 — Track E No-Fix / EOL (Includes Tier 1 ONLY)', value: t3Rows.length, notes: `Architect / AppSec decision (Option 1-5) + interim virtual patches` },
    { kpi: 'quick-wins-external (External Minor/Patch — Record-Only)', value: qwExtRows.length, notes: 'Same-major external quick wins awaiting internal Nexus mirror sync (NOT applied)' },
    { kpi: 'track-D-external (External Major Upgrades — Record-Only)', value: tdExtRows.length, notes: 'Major-version external upgrades awaiting internal Nexus onboarding & Track D review (NOT applied)' }
  ];

  const appRollupRows = apps.map((a) => {
    const cves = sanitizeValidFindings(a.cves || []);
    const cleared = cves.filter((c) => c.cleared).length;
    const prPkgEmitted = a.tieredPrPackage?.emitted === true || Boolean(a.tieredPrPackage?.workspaceOutputDir);
    const prPackageStatus =
      cves.length === 0
        ? 'No findings — no PR package needed'
        : prPkgEmitted
          ? 'PR package emitted'
          : a.tieredPrPackage?.skippedReason === 'NO_TRUE_PATCHES_APPLIED'
            ? 'No PR package (0 true patches applied)'
            : 'No PR package emitted';
    return {
      application: a.appName || a.applicationId || '-',
      repoSlug: a.repoSlug || a.appName || '-',
      ecosystem: a.ecosystem || 'unknown',
      findingSummary: cves.length === 0 ? 'No findings' : `${cves.length} CVE(s) (${cleared} cleared / ${cves.length - cleared} open)`,
      totalCves: cves.length,
      clearedCves: cleared,
      openCves: cves.length - cleared,
      tier1Count: cves.filter((c) => classifyRemediationTier(c).tierNumber === 1).length,
      tier2Count: cves.filter((c) => classifyRemediationTier(c).tierNumber === 2).length,
      tier3Count: cves.filter((c) => classifyRemediationTier(c).tierNumber === 3).length,
      buildStatus: a.buildStatus || '-',
      buildVerified: a.buildVerified ? 'YES' : 'NO',
      prPackageStatus,
      tieredArchive: prPkgEmitted ? a.tieredPrPackage?.compression?.archivePath || a.tieredPrPackage?.archivePath || '' : ''
    };
  });

  const sheets = [
    {
      name: 'Executive Summary',
      columns: [
        { header: 'Executive KPI', key: 'kpi', width: 48 },
        { header: 'Metric', key: 'value', width: 22 },
        { header: 'Key Context & Action Signal', key: 'notes', width: 54 }
      ],
      rows: execRows
    },
    { name: 'CVE ID Breakdown', columns: CVE_BREAKDOWN_COLUMNS, rows: allRows },
    { name: 'Tier 1 Quick Wins', columns: CVE_BREAKDOWN_COLUMNS, rows: t1Rows },
    { name: 'Tier 2 Track D Major', columns: CVE_BREAKDOWN_COLUMNS, rows: t2Rows },
    { name: 'Tier 3 Track E No-Fix EOL', columns: CVE_BREAKDOWN_COLUMNS, rows: t3Rows },
    { name: 'quick-wins-external', columns: CVE_BREAKDOWN_COLUMNS, rows: qwExtRows },
    { name: 'track-D-external', columns: CVE_BREAKDOWN_COLUMNS, rows: tdExtRows },
    {
      name: 'App Portfolio Rollup',
      columns: [
        { header: 'Application', key: 'application', width: 26 },
        { header: 'Repo Slug', key: 'repoSlug', width: 26 },
        { header: 'Ecosystem', key: 'ecosystem', width: 14 },
        { header: 'Findings Summary', key: 'findingSummary', width: 32 },
        { header: 'Total CVEs', key: 'totalCves', width: 12 },
        { header: 'Cleared', key: 'clearedCves', width: 12 },
        { header: 'Open', key: 'openCves', width: 12 },
        { header: 'Tier 1', key: 'tier1Count', width: 10 },
        { header: 'Tier 2', key: 'tier2Count', width: 10 },
        { header: 'Tier 3', key: 'tier3Count', width: 10 },
        { header: 'Build Status', key: 'buildStatus', width: 28 },
        { header: 'Build Verified', key: 'buildVerified', width: 14 },
        { header: 'PR Package Status', key: 'prPackageStatus', width: 34 },
        { header: 'Compressed PR Bundle', key: 'tieredArchive', width: 42 }
      ],
      rows: appRollupRows
    }
  ];

  const parentCohorts = Array.isArray(metrics.parentBomCohorts) ? metrics.parentBomCohorts : [];
  if (parentCohorts.length > 0) {
    sheets.push({
      name: 'Parent BOM Leverage',
      columns: [
        { header: 'Shared Parent POM (FQN)', key: 'parentKey', width: 38 },
        { header: 'Installed Version', key: 'installedVersion', width: 18 },
        { header: 'Recommended Version', key: 'recommendedVersion', width: 20 },
        { header: 'Availability / Gate', key: 'availability', width: 26 },
        { header: 'Affected Repos', key: 'affectedReposCount', width: 15 },
        { header: 'Leverage (x)', key: 'leverageMultiplier', width: 14 },
        { header: 'Subsumed CVEs', key: 'subsumedCvesCount', width: 15 },
        { header: 'Crit/High Cleared', key: 'criticalHighCleared', width: 18 },
        { header: 'Stale Overrides Scrubbed', key: 'staleOverridesCleaned', width: 22 },
        { header: 'Canary Pass %', key: 'canaryPassRate', width: 15 },
        { header: 'SCM Repository', key: 'scmRepoUrl', width: 38 }
      ],
      rows: parentCohorts.map((c) => ({
        parentKey: c.parentKey || '-',
        installedVersion: c.installedVersion || '-',
        recommendedVersion: c.recommendedVersion || 'Pending Platform Release',
        availability: c.availability || 'MONITORED',
        affectedReposCount: Number(c.affectedReposCount || 0),
        leverageMultiplier: `${Number(c.leverageMultiplier || 1)}x`,
        subsumedCvesCount: Number(c.subsumedCvesCount || 0),
        criticalHighCleared: Number(c.criticalHighCleared || 0),
        staleOverridesCleaned: Number(c.staleOverridesCleaned || 0),
        canaryPassRate: c.canaryPassRatePct != null ? `${c.canaryPassRatePct}%` : '-',
        scmRepoUrl: c.scmRepoUrl || ''
      }))
    });
  }

  return writeXlsxWorkbook(outPath, sheets);
}
