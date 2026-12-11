import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const ISO_TIMESTAMP_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})?$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const DEFAULT_SCRUB_KEYS = new Set([
  'timestamp',
  'createdAt',
  'updatedAt',
  'requestId',
  'traceId',
  'refId',
  'id'
]);

export function scrubPayload(value, { scrubKeys = DEFAULT_SCRUB_KEYS } = {}, keyName = '') {
  if (value === null || value === undefined) return value;

  if (typeof value === 'string') {
    if (UUID_RE.test(value)) return '<UUID>';
    if (ISO_TIMESTAMP_RE.test(value)) return '<TIMESTAMP>';
    if (scrubKeys.has(keyName) && /^(REM|TXN|REQ)-[A-Z0-9-]+$/i.test(value)) {
      return '<GENERATED_REF>';
    }
    return value;
  }

  if (Array.isArray(value)) {
    return value.map((item) => scrubPayload(item, { scrubKeys }));
  }

  if (typeof value === 'object') {
    const out = {};
    for (const k of Object.keys(value).sort()) {
      const v = value[k];
      if (scrubKeys.has(k) && (typeof v === 'number' || (typeof v === 'string' && v.length > 0))) {
        if (k === 'id' && typeof v === 'number') {
          out[k] = '<ID>';
          continue;
        }
        if (k === 'refId' || k === 'requestId' || k === 'traceId') {
          out[k] = `<${k.toUpperCase()}>`;
          continue;
        }
      }
      out[k] = scrubPayload(v, { scrubKeys }, k);
    }
    return out;
  }

  return value;
}

export function hashCanonical(obj) {
  return crypto.createHash('sha256').update(JSON.stringify(obj)).digest('hex');
}

export function captureGoldenMaster(filePath, records, scrubRules = {}) {
  const normalized = records.map((r) => scrubPayload(r, scrubRules));
  const sorted = [...normalized].sort((a, b) =>
    String(a.scenario || '').localeCompare(String(b.scenario || ''))
  );
  const hash = hashCanonical(sorted);
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(
    filePath,
    JSON.stringify({ schemaVersion: '1.0.0', hash, count: sorted.length, records: sorted }, null, 2) + '\n',
    'utf8'
  );
  return { filePath, hash, count: sorted.length };
}

function deepDiff(a, b, currentPath = '$', diffs = []) {
  if (a === b) return diffs;
  if (typeof a !== typeof b || a === null || b === null || Array.isArray(a) !== Array.isArray(b)) {
    diffs.push({ path: currentPath, expected: a, actual: b });
    return diffs;
  }
  if (Array.isArray(a)) {
    const maxLen = Math.max(a.length, b.length);
    for (let i = 0; i < maxLen; i++) {
      deepDiff(a[i], b[i], `${currentPath}[${i}]`, diffs);
    }
    return diffs;
  }
  if (typeof a === 'object') {
    const keys = new Set([...Object.keys(a), ...Object.keys(b)]);
    for (const k of Array.from(keys).sort()) {
      deepDiff(a[k], b[k], `${currentPath}.${k}`, diffs);
    }
    return diffs;
  }
  diffs.push({ path: currentPath, expected: a, actual: b });
  return diffs;
}

export function diffGoldenMaster(baselinePath, candidatePath, scrubRules = {}) {
  const baseDoc = JSON.parse(fs.readFileSync(baselinePath, 'utf8'));
  const candDoc = JSON.parse(fs.readFileSync(candidatePath, 'utf8'));
  const baseRecords = (baseDoc.records || baseDoc).map((r) => scrubPayload(r, scrubRules));
  const candRecords = (candDoc.records || candDoc).map((r) => scrubPayload(r, scrubRules));
  const baselineHash = hashCanonical(baseRecords);
  const candidateHash = hashCanonical(candRecords);
  const diffs = deepDiff(baseRecords, candRecords);
  return {
    matched: diffs.length === 0,
    baselineHash,
    candidateHash,
    diffs
  };
}
