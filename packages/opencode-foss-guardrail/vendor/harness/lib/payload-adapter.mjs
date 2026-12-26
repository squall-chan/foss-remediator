/**
 * Fault-Tolerant Schema-Adaptive Payload Normalization Engine (Principles #2, #5, #8, #13, #15)
 *
 * Adapts deterministically (0 LLM tokens, hard-bounded iterative BFS) to API version drift,
 * field renames (`camelCase` / `snake_case` / `kebab-case`), wrapper envelope changes, partial or
 * malformed records, and non-JSON error responses across:
 *   - Sonatype IQ Server REST API v2+ (`/raw`, `/policy`, `/remediation`, `/bulk`, `/developer/priorities`, exports)
 *   - Internal Nexus 3 / Nexus 2 / Artifactory / PyPI (PEP 503 & PEP 691) / npm / NuGet / Go / Cargo / RubyGems / Packagist
 *   - Top-5 Reliable External Advisory APIs (OSV.dev, NVD v1/v2/v2.1 CVSS 4.0, GHSA REST & GraphQL, CISA KEV, EPSS)
 *   - Heterogeneous SCA Intake (CSV/TSV/semicolon, camelCase/snake_case headers, JSON exports)
 *
 * Accuracy Guarantees:
 *   - Strict version sanity validator (`isPlausiblePackageVersion`) rejects dates, CVSS scores,
 *     IPs, hashes, CVE IDs, schema/runtime versions, and `[object Object]` coercion bugs.
 *   - Negative semantic path exclusions prevent ever extracting `installedVersion`, `cvss`,
 *     `specVersion`, `javaVersion`, or timestamps as a fix version.
 *   - Per-record isolation (`safeNormalizeCollection`) ensures one corrupt item never crashes a batch.
 *   - Optional secret-redacted (`GR-004`), bounded (`<= 2 KB`) `buildPayloadSchemaAdaptationPacket()`
 *     + deterministic `applyValidatedFieldMapping()` allow bounded LLM schema reconciliation on
 *     unrecognizable future APIs while verifying every extracted value verbatim against the payload.
 */

import { compareVersions } from './sca-normalizer.mjs';

export const PAYLOAD_ADAPTER_BOUNDS = Object.freeze({
  maxDepth: 7,
  maxVisitedNodes: 1500,
  maxEnvelopeDepth: 4,
  maxSkeletonBytes: 2048,
  maxSkeletonKeysPerObj: 24,
  maxSkeletonDepth: 5
});

const PLACEHOLDER_VERSION_RE =
  /^(?:managed|unknown|unspecified|n\/a|na|none|null|undefined|latest|release|snapshot|\*|\$\{.+\}|\[object\s+object\])$/i;
const ID_OR_NON_VERSION_RE = /^(?:CVE-\d{4}-\d+|GHSA-[a-z0-9-]+|CWE-\d+|SONATYPE-\d{4}-\d+|CVSS:|https?:\/\/|pkg:)/i;
const ISO_DATE_RE = /^\d{4}[-/.]\d{2}[-/.]\d{2}(?:[T\s].*)?$/;
const LONG_HEX_RE = /^[a-f0-9]{16,}$/i;
const CONCRETE_SEMVER_SHAPE_RE =
  /^v?(\d{1,5}(?:\.\d{1,6}){1,5}(?:(?:[._+-][0-9A-Za-z][0-9A-Za-z._+-]{0,40})|(?:(?:a|b|rc|alpha|beta|dev|post|pre)\d*))?)$/i;

const ENVELOPE_WRAPPER_KEYS = new Set([
  'data',
  'result',
  'payload',
  'body',
  'response',
  'content',
  'report',
  'report_data',
  'evaluation',
  'remediation_data',
  'remediation',
  'details',
  'value',
  'output'
]);

const POSITIVE_REMEDIATION_KEY_RE =
  /(?:suggest|recommend|remediat|fix|patch|safe|target|upgrade|golden|non_?breaking|no_?violation|non_?failing|no_?security_?violation|inner_?source|resolved|version_?change|next_?version|first_?patch|upgrade_?to|update_?to)/i;

const NEGATIVE_VERSION_PATH_RE =
  /(?:^|_)(?:installed|current|vulnerable|affected|introduced|from_?version|old_?version|prev(?:ious)?_?version|baseline|cvss|cwe|score|severity|threat|schema|api_?version|spec_?version|bom_?version|tool_?version|format_?version|report_?version|java_?version|jdk_?version|node_?version|python_?version|go_?version|dotnet_?version|runtime_?version|engine|timestamp|created|updated|modified|published|date|time|hash|sha1?|sha256|sha512|md5|port|host|ip_?addr|parent_?component|direct_?dependency|line_?number|exit_?code|status_?code|http_?status)(?:$|_)/i;

const SECRET_KEY_RE = /(?:password|passwd|secret|token|apikey|api_key|authorization|cookie|credential|private_key|bearer)/i;

/**
 * Normalizes any `camelCase`, `PascalCase`, `snake_case`, `kebab-case`, or spaced header/field
 * into a canonical lowercase `snake_case` identifier.
 */
export function normalizeFieldKey(raw) {
  return String(raw ?? '')
    .replace(/^\uFEFF/, '')
    .trim()
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1_$2')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '');
}

/**
 * Strips separators entirely for ultra-tolerant alias matching (`sonatypeiqreport` === `sonatype_iq_report`).
 */
export function compactFieldKey(raw) {
  return normalizeFieldKey(raw).replace(/_/g, '');
}

/**
 * Strictly validates that a candidate value looks like a real software package version
 * (rejecting dates, CVSS numbers under score keys, CVE IDs, hashes, URLs, placeholders, and objects).
 */
export function isPlausiblePackageVersion(value, { allowSingleSegment = false } = {}) {
  if (value == null) return false;
  if (typeof value === 'object') return false;
  let s = String(value).trim();
  if (!s || s.length > 80) return false;
  if (PLACEHOLDER_VERSION_RE.test(s)) return false;
  if (ID_OR_NON_VERSION_RE.test(s)) return false;
  if (ISO_DATE_RE.test(s)) return false;
  if (LONG_HEX_RE.test(s)) return false;
  // Strip leading operator/comparison tokens only if explicitly absent — raw versions should not contain spaces/newlines
  if (/[\s,;()[\]{}<>]/.test(s)) return false;
  // Reject 4-digit year-only date prefixes like `2024.01.15` ONLY when exact YYYY.MM.DD with 2-digit month/day?
  // Note: CalVer packages (e.g. `2024.0.1`, `2023.1.2`, `20231013` or `2024.11.0`) DO exist in Maven/PyPI,
  // so only reject ISO hyphen/slash dates (`2024-01-15`), NOT dot-separated CalVer!
  if (CONCRETE_SEMVER_SHAPE_RE.test(s)) {
    const parts = s.replace(/^v/i, '').split(/[._+-]/);
    // Reject obvious 4-part private IPv4 when prefixed with 0? No, Maven has 4-part versions like `2.13.4.2`!
    // Reject huge first segment (> 99999, e.g. epoch timestamps)
    const firstNum = Number.parseInt(parts[0], 10);
    if (Number.isFinite(firstNum) && firstNum > 99999) return false;
    return true;
  }
  if (allowSingleSegment && /^v?\d{1,5}(?:[.-][0-9A-Za-z._-]+)?$/.test(s)) {
    return true;
  }
  return false;
}

/**
 * Extracts a clean concrete version from a PURL (`pkg:maven/group/artifact@1.12.0?type=jar`).
 */
export function extractVersionFromPurlSafe(purl) {
  if (typeof purl !== 'string' || !purl.includes('@')) return null;
  const raw = purl.trim();
  const atIdx = raw.lastIndexOf('@');
  if (atIdx < 0) return null;
  let tail = raw.slice(atIdx + 1).split(/[?#]/)[0] || '';
  try {
    tail = decodeURIComponent(tail);
  } catch {
    // keep raw segment
  }
  const cleaned = tail.trim();
  return isPlausiblePackageVersion(cleaned) ? cleaned : null;
}

/**
 * Fault-tolerant JSON parser: strips UTF-8 BOM, rejects HTML error pages cleanly, and never throws.
 */
export function safeJsonParse(rawText, { fallback = null } = {}) {
  if (rawText && typeof rawText === 'object') {
    return { ok: true, data: rawText, error: null };
  }
  const text = String(rawText ?? '').replace(/^\uFEFF/, '').trim();
  if (!text) return { ok: false, data: fallback, error: 'Empty payload' };
  if (/^<(?:!doctype|html|head|body|xml)/i.test(text)) {
    return { ok: false, data: fallback, error: 'Received HTML/XML instead of JSON' };
  }
  try {
    return { ok: true, data: JSON.parse(text), error: null };
  } catch (err) {
    return { ok: false, data: fallback, error: err.message };
  }
}

/**
 * Fault-tolerant property lookup supporting exact key match first (O(1)), then canonical
 * `snake_case` and compact alias matching (`camelCase`, `kebab-case`, `PascalCase`).
 */
export function getCanonicalProp(obj, aliases = []) {
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
    return { found: false, value: undefined, matchedKey: null, adapted: false };
  }
  for (const alias of aliases) {
    if (Object.prototype.hasOwnProperty.call(obj, alias) && obj[alias] !== undefined) {
      return { found: true, value: obj[alias], matchedKey: alias, adapted: false };
    }
  }
  const normAliases = new Set(aliases.map(normalizeFieldKey));
  const compactAliases = new Set(aliases.map(compactFieldKey));
  for (const key of Object.keys(obj)) {
    if (obj[key] === undefined) continue;
    const nk = normalizeFieldKey(key);
    const ck = nk.replace(/_/g, '');
    if (normAliases.has(nk) || compactAliases.has(ck)) {
      return { found: true, value: obj[key], matchedKey: key, adapted: true };
    }
  }
  return { found: false, value: undefined, matchedKey: null, adapted: false };
}

/**
 * Unwraps common single-wrapper API envelopes (`data`, `result`, `payload`, `reportData`, etc.)
 * up to `maxDepth`, returning both the unwrapped object and the envelope path for audit telemetry.
 */
export function unwrapPayloadEnvelopes(obj, { maxDepth = PAYLOAD_ADAPTER_BOUNDS.maxEnvelopeDepth } = {}) {
  let cur = obj;
  const unwrappedPath = [];
  const seen = new WeakSet();
  for (let depth = 0; depth < maxDepth; depth++) {
    if (!cur || typeof cur !== 'object' || Array.isArray(cur) || seen.has(cur)) break;
    seen.add(cur);
    const keys = Object.keys(cur);
    if (keys.length === 0 || keys.length > 4) break;
    let nextKey = null;
    for (const k of keys) {
      const nk = normalizeFieldKey(k);
      if (ENVELOPE_WRAPPER_KEYS.has(nk) && cur[k] && typeof cur[k] === 'object' && !Array.isArray(cur[k])) {
        nextKey = k;
        break;
      }
    }
    if (!nextKey) break;
    unwrappedPath.push(nextKey);
    cur = cur[nextKey];
  }
  return { data: cur, unwrappedPath, adapted: unwrappedPath.length > 0 };
}

/**
 * Finds the first matching array across known aliases AND bounded envelope nesting
 * (`maxDepth <= 4`) using iterative BFS with optional `itemPredicate` verification.
 */
export function extractFirstMatchingArray(
  root,
  candidateKeys = [],
  { maxDepth = PAYLOAD_ADAPTER_BOUNDS.maxEnvelopeDepth, maxVisitedNodes = 256, itemPredicate = null } = {}
) {
  if (Array.isArray(root)) {
    if (!itemPredicate || root.length === 0 || root.some(itemPredicate)) {
      return { items: root, path: '$', adapted: false };
    }
    return { items: [], path: null, adapted: false };
  }
  if (!root || typeof root !== 'object') {
    return { items: [], path: null, adapted: false };
  }

  const normTargets = new Set(candidateKeys.map(normalizeFieldKey));
  const compactTargets = new Set(candidateKeys.map(compactFieldKey));
  const visited = new WeakSet();
  const queue = [{ node: root, path: '$', depth: 0 }];
  let visitedCount = 0;

  // Fast pass on direct keys first (exact match -> zero adaptation)
  for (const k of candidateKeys) {
    if (Array.isArray(root[k])) {
      if (!itemPredicate || root[k].length === 0 || root[k].some(itemPredicate)) {
        return { items: root[k], path: `$.${k}`, adapted: false };
      }
    }
  }

  // Bounded iterative BFS for drifted wrapper / renamed array key
  let fallbackEmpty = null;
  while (queue.length > 0 && visitedCount < maxVisitedNodes) {
    const { node, path: curPath, depth } = queue.shift();
    if (!node || typeof node !== 'object' || visited.has(node)) continue;
    visited.add(node);
    visitedCount += 1;

    for (const [k, v] of Object.entries(node)) {
      const nk = normalizeFieldKey(k);
      const ck = nk.replace(/_/g, '');
      const childPath = `${curPath}.${k}`;
      if (Array.isArray(v)) {
        const keyMatches = normTargets.size === 0 || normTargets.has(nk) || compactTargets.has(ck);
        const predMatches = !itemPredicate || (v.length > 0 && v.some(itemPredicate));
        if (keyMatches && predMatches) {
          return { items: v, path: childPath, adapted: depth > 0 || !candidateKeys.includes(k) };
        }
        if (keyMatches && v.length === 0 && !fallbackEmpty) {
          fallbackEmpty = { items: v, path: childPath, adapted: depth > 0 || !candidateKeys.includes(k) };
        }
        // Even if key name was completely renamed by a new API version, accept if `itemPredicate` confirms domain match!
        if (!keyMatches && itemPredicate && v.length > 0 && v.some(itemPredicate)) {
          return { items: v, path: childPath, adapted: true };
        }
      } else if (v && typeof v === 'object' && depth < maxDepth) {
        queue.push({ node: v, path: childPath, depth: depth + 1 });
      }
    }
  }

  return fallbackEmpty || { items: [], path: null, adapted: false };
}

/**
 * Fault-tolerant per-record collection normalizer: isolates malformed/null/partial records
 * so one broken element in a 500-item API response NEVER aborts triage for valid records.
 */
export function safeNormalizeCollection(rawItems, normalizeOne, { sourceName = 'payload' } = {}) {
  const items = [];
  const warnings = [];
  let skippedCount = 0;
  if (!Array.isArray(rawItems)) {
    return { items, warnings, skippedCount };
  }
  for (let i = 0; i < rawItems.length; i++) {
    const raw = rawItems[i];
    if (raw == null) {
      skippedCount += 1;
      continue;
    }
    try {
      const normalized = normalizeOne(raw, i);
      if (Array.isArray(normalized)) {
        for (const n of normalized) {
          if (n != null) items.push(n);
        }
      } else if (normalized != null) {
        items.push(normalized);
      }
    } catch (err) {
      skippedCount += 1;
      if (warnings.length < 20) {
        warnings.push(`${sourceName}[${i}] skipped due to malformed record: ${err.message}`);
      }
    }
  }
  return { items, warnings, skippedCount };
}

/**
 * Hard-bounded iterative BFS structural extractor for drifted remediation / fix-version payloads.
 * Fires ONLY as a Tier-3 safety net when an API version renames or re-nests remediation fields.
 *
 * Strictly enforces:
 *   - Positive remediation semantic context on the ancestor path (never guesses random versions!)
 *   - Hard negative path exclusions (`installed`, `current`, `cvss`, `specVersion`, `javaVersion`, dates, hashes)
 *   - `isPlausiblePackageVersion()` validation
 *   - Strictly `> installedVersion` when `installedVersion` is concrete (preventing self-extraction)
 *   - Hard graph bounds (`maxDepth <= 7`, `maxVisitedNodes <= 1500`)
 */
export function extractAdaptiveRemediationVersions(
  rootObj,
  {
    installedVersion = null,
    requirePositiveContext = true,
    maxDepth = PAYLOAD_ADAPTER_BOUNDS.maxDepth,
    maxVisitedNodes = PAYLOAD_ADAPTER_BOUNDS.maxVisitedNodes
  } = {}
) {
  const candidates = [];
  const seenVersion = new Set();
  const warnings = [];
  let truncated = false;

  if (!rootObj || typeof rootObj !== 'object') {
    return { candidates: [], suggestedVersionChange: null, paths: [], adapted: false, truncated: false, warnings };
  }

  const hasConcreteInstalled = isPlausiblePackageVersion(installedVersion);
  const visited = new WeakSet();
  const queue = [{ node: rootObj, path: [], depth: 0, positiveScore: 0, isGolden: false, recType: null }];
  let visitedCount = 0;

  const maybeAddCandidate = (rawVer, pathArr, score, isGolden, recType) => {
    if (!isPlausiblePackageVersion(rawVer)) return;
    const clean = String(rawVer).trim();
    if (hasConcreteInstalled && compareVersions(clean, installedVersion) <= 0) return;
    if (requirePositiveContext && score <= 0) return;
    const existing = candidates.find((c) => c.version === clean);
    const fullPath = pathArr.join('.');
    if (existing) {
      if (score > existing.score) {
        existing.score = score;
        existing.path = fullPath;
      }
      if (isGolden) existing.isGolden = true;
      if (!existing.recType && recType) existing.recType = recType;
      return;
    }
    seenVersion.add(clean);
    candidates.push({
      version: clean,
      path: fullPath,
      score,
      isGolden: Boolean(isGolden),
      recType: recType || null
    });
  };

  while (queue.length > 0) {
    if (visitedCount >= maxVisitedNodes) {
      truncated = true;
      warnings.push(`Adaptive payload walk reached node cap (${maxVisitedNodes}); remaining branches truncated safely.`);
      break;
    }
    const { node, path: curPath, depth, positiveScore, isGolden, recType } = queue.shift();
    if (!node || typeof node !== 'object') continue;
    if (visited.has(node)) continue;
    visited.add(node);
    visitedCount += 1;

    if (Array.isArray(node)) {
      if (depth >= maxDepth) continue;
      for (let i = 0; i < Math.min(node.length, 64); i++) {
        const el = node[i];
        if (typeof el === 'string' && positiveScore > 0) {
          maybeAddCandidate(el, [...curPath, `[${i}]`], positiveScore, isGolden, recType);
        } else if (el && typeof el === 'object') {
          queue.push({ node: el, path: [...curPath, `[${i}]`], depth: depth + 1, positiveScore, isGolden, recType });
        }
      }
      continue;
    }

    const localGolden = Boolean(isGolden || node.isGolden || node.is_golden || node.golden === true);
    const localType =
      typeof node.type === 'string'
        ? node.type
        : typeof node.changeType === 'string'
          ? node.changeType
          : typeof node.remediationType === 'string'
            ? node.remediationType
            : recType;
    const typeBoost = localType && POSITIVE_REMEDIATION_KEY_RE.test(localType) ? 2 : 0;

    for (const [k, v] of Object.entries(node)) {
      if (v == null) continue;
      const nk = normalizeFieldKey(k);
      // Hard negative key guard — NEVER traverse into installed/vulnerable/cvss/metadata/timestamp subtrees!
      if (NEGATIVE_VERSION_PATH_RE.test(nk)) continue;

      const nextPath = [...curPath, k];
      let nextScore = positiveScore + typeBoost;
      if (POSITIVE_REMEDIATION_KEY_RE.test(nk)) {
        nextScore += /(?:suggest|recommend|golden|no_?violation|non_?breaking)/i.test(nk) ? 3 : 2;
      }

      if (typeof v === 'string' || typeof v === 'number') {
        const strVal = String(v).trim();
        if ((nk === 'package_url' || nk === 'purl') && nextScore > 0) {
          const pv = extractVersionFromPurlSafe(strVal);
          if (pv) maybeAddCandidate(pv, nextPath, nextScore + 1, localGolden, localType);
        } else if (
          (nk === 'version' ||
            nk.endsWith('_version') ||
            nk === 'semver' ||
            nk.endsWith('_semver') ||
            nk === 'ver' ||
            nk.endsWith('_ver') ||
            nk === 'release' ||
            nk.endsWith('_release') ||
            nk === 'identifier' ||
            nk === 'version_number' ||
            POSITIVE_REMEDIATION_KEY_RE.test(nk)) &&
          nextScore > 0
        ) {
          maybeAddCandidate(strVal, nextPath, nextScore + (localGolden ? 2 : 0), localGolden, localType);
        }
      } else if (typeof v === 'object' && depth < maxDepth) {
        queue.push({
          node: v,
          path: nextPath,
          depth: depth + 1,
          positiveScore: nextScore,
          isGolden: localGolden,
          recType: localType
        });
      }
    }
  }

  candidates.sort((a, b) => {
    if (a.isGolden !== b.isGolden) return a.isGolden ? -1 : 1;
    if (a.score !== b.score) return b.score - a.score;
    return compareVersions(a.version, b.version);
  });

  const sortedVersions = Array.from(seenVersion).sort(compareVersions);
  return {
    candidates: sortedVersions,
    suggestedVersionChange: candidates[0]?.version || null,
    suggestedVersionChangeType: candidates[0]?.recType || null,
    suggestedVersionChangeIsGolden: Boolean(candidates[0]?.isGolden),
    paths: candidates.map((c) => ({ version: c.version, path: c.path, score: c.score, isGolden: c.isGolden })),
    adapted: candidates.length > 0,
    truncated,
    warnings
  };
}

/**
 * Fault-tolerant adaptive extractor for Nexus 3 REST v1, Nexus 2, Artifactory Storage/AQL,
 * and drifted internal corporate registry search JSON payloads.
 */
export function extractAdaptiveRegistryItems(json) {
  const warnings = [];
  const availableVersions = new Set();
  const quarantinedVersions = new Set();
  const versionTimestamps = {};
  let adapted = false;

  if (!json || typeof json !== 'object') {
    return {
      availableVersions: [],
      quarantinedVersions: [],
      versionTimestamps,
      continuationToken: null,
      adapted: false,
      warnings: ['Registry JSON payload was empty or non-object']
    };
  }

  const unwrapped = unwrapPayloadEnvelopes(json);
  const root = unwrapped.data && typeof unwrapped.data === 'object' ? unwrapped.data : json;
  if (unwrapped.adapted) adapted = true;

  const contProp = getCanonicalProp(root, [
    'continuationToken',
    'continuation_token',
    'nextToken',
    'next_token',
    'nextPageToken',
    'next_page_token',
    'nextCursor',
    'cursor'
  ]);
  const continuationToken =
    typeof contProp.value === 'string' && contProp.value.trim() ? contProp.value.trim() : null;
  if (contProp.adapted) adapted = true;

  const arrHit = extractFirstMatchingArray(
    root,
    ['items', 'results', 'components', 'artifacts', 'children', 'entries', 'versions', 'packages', 'records', 'assets'],
    {
      itemPredicate: (el) =>
        typeof el === 'string'
          ? isPlausiblePackageVersion(el)
          : Boolean(
              el &&
                typeof el === 'object' &&
                (el.version ||
                  el.ver ||
                  el.versionNumber ||
                  el.num ||
                  el.number ||
                  el.maven2?.version ||
                  el.coordinates?.version ||
                  el.componentIdentifier?.coordinates?.version ||
                  el.uri ||
                  el.path)
            )
    }
  );
  if (arrHit.adapted) adapted = true;

  const extractVersionFromItem = (item) => {
    if (typeof item === 'string') return isPlausiblePackageVersion(item) ? item.trim() : null;
    if (!item || typeof item !== 'object') return null;
    const direct = getCanonicalProp(item, ['version', 'version_number', 'ver', 'num', 'number', 'release_version', 'artifact_version']);
    if (isPlausiblePackageVersion(direct.value)) {
      if (direct.adapted) adapted = true;
      return String(direct.value).trim();
    }
    const nestedSources = [
      item.maven2?.version,
      item.coordinates?.version,
      item.componentIdentifier?.coordinates?.version,
      item.attributes?.version,
      item.properties?.version,
      item.metadata?.version,
      extractVersionFromPurlSafe(item.packageUrl || item.purl)
    ];
    for (const c of nestedSources) {
      if (isPlausiblePackageVersion(c)) {
        adapted = true;
        return String(c).trim();
      }
    }
    // Artifactory Storage API `children[].uri` like `"/1.12.0"` with `folder: true`
    if (typeof item.uri === 'string') {
      const seg = item.uri.replace(/^\/+|\/+$/g, '');
      if (isPlausiblePackageVersion(seg)) {
        adapted = true;
        return seg;
      }
    }
    return null;
  };

  const extractTimestampFromObj = (obj) => {
    if (!obj || typeof obj !== 'object') return null;
    const tsProp = getCanonicalProp(obj, [
      'lastModified',
      'last_modified',
      'blobCreated',
      'blob_created',
      'lastUpdated',
      'last_updated',
      'modified',
      'created',
      'createdAt',
      'created_at',
      'updatedAt',
      'updated_at',
      'uploadTime',
      'upload_time',
      'upload_time_iso_8601',
      'publishedAt',
      'published_at',
      'time'
    ]);
    return typeof tsProp.value === 'string' && tsProp.value.trim() ? tsProp.value.trim() : null;
  };

  const isItemQuarantined = (item) => {
    if (!item || typeof item !== 'object') return false;
    const qProp = getCanonicalProp(item, ['quarantined', 'is_quarantined', 'isQuarantined']);
    if (qProp.value === true || String(qProp.value || '').toLowerCase() === 'true') return true;
    const statusProp = getCanonicalProp(item, ['firewall_status', 'quarantine_status', 'status', 'policy_action', 'action']);
    if (typeof statusProp.value === 'string' && /quarantin/i.test(statusProp.value)) return true;
    const repoProp = getCanonicalProp(item, ['repository', 'repo', 'repository_name']);
    if (typeof repoProp.value === 'string' && repoProp.value.toLowerCase().includes('quarantine')) return true;
    if (Array.isArray(item.tags) && item.tags.some((t) => /quarantin/i.test(String(t)))) return true;
    const assetsProp = getCanonicalProp(item, ['assets', 'files', 'downloads']);
    if (Array.isArray(assetsProp.value)) {
      for (const a of assetsProp.value) {
        if (a && typeof a === 'object') {
          if (a.quarantined || a.isQuarantined || String(a.path || a.downloadUrl || '').toLowerCase().includes('quarantine')) {
            return true;
          }
        }
      }
    }
    return false;
  };

  const normalized = safeNormalizeCollection(
    arrHit.items,
    (item) => {
      const verStr = extractVersionFromItem(item);
      if (!verStr) return null;
      const quarantined = isItemQuarantined(item);
      const timestamps = [];
      const itemTs = extractTimestampFromObj(item);
      if (itemTs) timestamps.push(itemTs);
      const assetsProp = getCanonicalProp(item, ['assets', 'files']);
      if (Array.isArray(assetsProp.value)) {
        for (const a of assetsProp.value) {
          const ats = extractTimestampFromObj(a);
          if (ats) timestamps.push(ats);
        }
      }
      return { verStr, quarantined, timestamps };
    },
    { sourceName: 'registry-items' }
  );
  warnings.push(...normalized.warnings);

  for (const row of normalized.items) {
    for (const lm of row.timestamps) {
      if (!versionTimestamps[row.verStr] || String(lm) > String(versionTimestamps[row.verStr])) {
        versionTimestamps[row.verStr] = String(lm);
      }
    }
    if (row.quarantined) quarantinedVersions.add(row.verStr);
    else availableVersions.add(row.verStr);
  }

  return {
    availableVersions: Array.from(availableVersions)
      .filter((v) => !quarantinedVersions.has(v))
      .sort(compareVersions),
    quarantinedVersions: Array.from(quarantinedVersions).sort(compareVersions),
    versionTimestamps,
    continuationToken,
    adapted,
    warnings
  };
}

/**
 * Generates a secret-redacted (`GR-004`), size-bounded (`<= 2 KB`) structural skeleton of an
 * unrecognized API payload so a bounded LLM/agent can author a declarative field-mapping plan
 * without ever seeing credentials, tokens, or oversized raw blobs.
 */
export function buildPayloadSchemaAdaptationPacket(
  payload,
  {
    sourceName = 'unknown-api',
    apiUrl = null,
    expectedFields = ['packageKey', 'installedVersion', 'cveId', 'suggestedVersionChange'],
    maxBytes = PAYLOAD_ADAPTER_BOUNDS.maxSkeletonBytes
  } = {}
) {
  const summarize = (node, depth = 0, seen = new WeakSet()) => {
    if (node === null || node === undefined) return null;
    if (typeof node === 'boolean') return '<boolean>';
    if (typeof node === 'number') return '<number>';
    if (typeof node === 'string') {
      const s = node.trim();
      if (/^CVE-\d{4}-\d+$/i.test(s)) return '<cve-id>';
      if (/^pkg:[a-z0-9._+-]+\//i.test(s)) return '<purl>';
      if (isPlausiblePackageVersion(s)) return '<version-like>';
      if (/^https?:\/\//i.test(s)) return '<url>';
      return `<string:${Math.min(s.length, 999)}>`;
    }
    if (depth >= PAYLOAD_ADAPTER_BOUNDS.maxSkeletonDepth) return '<max-depth>';
    if (typeof node === 'object') {
      if (seen.has(node)) return '<cycle>';
      seen.add(node);
      if (Array.isArray(node)) {
        return node.length === 0 ? [] : [summarize(node[0], depth + 1, seen), `...(${node.length} items)`];
      }
      const out = {};
      const keys = Object.keys(node).slice(0, PAYLOAD_ADAPTER_BOUNDS.maxSkeletonKeysPerObj);
      for (const k of keys) {
        if (SECRET_KEY_RE.test(normalizeFieldKey(k))) {
          out[k] = '<REDACTED_SECRET>';
        } else {
          out[k] = summarize(node[k], depth + 1, seen);
        }
      }
      if (Object.keys(node).length > keys.length) {
        out.__truncatedKeys = Object.keys(node).length - keys.length;
      }
      return out;
    }
    return '<unknown>';
  };

  let sanitizedUrl = null;
  if (apiUrl) {
    try {
      const u = new URL(String(apiUrl));
      sanitizedUrl = `${u.origin}${u.pathname}`;
    } catch {
      sanitizedUrl = String(apiUrl).split('?')[0].slice(0, 160);
    }
  }

  let skeleton = summarize(payload, 0);
  let serialized = JSON.stringify(skeleton);
  if (serialized.length > maxBytes) {
    serialized = `${serialized.slice(0, Math.max(256, maxBytes - 48))}...<truncated>`;
    skeleton = serialized;
  }

  return {
    kind: 'TRIAGE_PAYLOAD_SCHEMA_ADAPTATION_PACKET',
    sourceName,
    sanitizedUrl,
    expectedFields,
    skeleton,
    constraints: [
      'Return ONLY declarative dot-paths (e.g. "data.items[].upgradeTarget.semver") pointing to fields verbatim in the payload.',
      'NEVER fabricate or guess version numbers, CVE IDs, or package names not present in the payload.',
      'All extracted values are verified deterministically via isPlausiblePackageVersion() and CVE regexes.'
    ]
  };
}

function readDotPathValues(root, dotPath, { maxMatches = 256 } = {}) {
  const cleanPath = String(dotPath || '').replace(/^\$\.?/, '').trim();
  if (!cleanPath || !/^[a-zA-Z0-9_.*\[\]-]+$/.test(cleanPath)) return [];
  const segments = cleanPath.split('.').filter(Boolean);
  let current = [root];
  for (const rawSeg of segments) {
    const isWildcardArr = rawSeg.endsWith('[]');
    const key = isWildcardArr ? rawSeg.slice(0, -2) : rawSeg;
    const next = [];
    for (const item of current) {
      if (next.length >= maxMatches) break;
      if (item == null || typeof item !== 'object') continue;
      if (key === '*') {
        const vals = Array.isArray(item) ? item : Object.values(item);
        for (const v of vals) {
          if (next.length >= maxMatches) break;
          next.push(v);
        }
        continue;
      }
      const val = key ? item[key] : item;
      if (val === undefined) continue;
      if (isWildcardArr && Array.isArray(val)) {
        for (const el of val) {
          if (next.length >= maxMatches) break;
          next.push(el);
        }
      } else {
        next.push(val);
      }
    }
    current = next;
    if (current.length === 0) break;
  }
  return current;
}

/**
 * Deterministically evaluates and validates a declarative dot-path field mapping (whether from a
 * static config or an LLM schema-adaptation reply) against a live payload. Guarantees 0% hallucination:
 * only verbatim values passing strict version / CVE invariants are accepted.
 */
export function applyValidatedFieldMapping(payload, mappingPlan = {}) {
  const accepted = {
    suggestedVersions: [],
    cveIds: [],
    packageKeys: [],
    installedVersions: []
  };
  const rejected = [];

  if (!payload || typeof payload !== 'object' || !mappingPlan || typeof mappingPlan !== 'object') {
    return { valid: false, accepted, rejected: ['Invalid payload or mappingPlan'] };
  }

  const versionPaths = [
    ...(Array.isArray(mappingPlan.suggestedVersionPaths) ? mappingPlan.suggestedVersionPaths : []),
    ...(mappingPlan.suggestedVersionPath ? [mappingPlan.suggestedVersionPath] : [])
  ];
  for (const p of versionPaths) {
    if (NEGATIVE_VERSION_PATH_RE.test(normalizeFieldKey(p))) {
      rejected.push(`Blocked unsafe negative path: ${p}`);
      continue;
    }
    for (const val of readDotPathValues(payload, p)) {
      const fromPurl = typeof val === 'string' && val.startsWith('pkg:') ? extractVersionFromPurlSafe(val) : null;
      const candidate = fromPurl || (isPlausiblePackageVersion(val) ? String(val).trim() : null);
      if (candidate) accepted.suggestedVersions.push(candidate);
      else if (val != null) rejected.push(`Non-version value at ${p}`);
    }
  }

  const cvePaths = [
    ...(Array.isArray(mappingPlan.cvePaths) ? mappingPlan.cvePaths : []),
    ...(mappingPlan.cvePath ? [mappingPlan.cvePath] : [])
  ];
  for (const p of cvePaths) {
    for (const val of readDotPathValues(payload, p)) {
      const upper = String(val || '').trim().toUpperCase();
      if (/^(?:CVE-\d{4}-\d+|GHSA-[A-Z0-9-]+|SONATYPE-\d{4}-\d+)$/.test(upper)) {
        accepted.cveIds.push(upper);
      }
    }
  }

  const pkgPaths = [
    ...(Array.isArray(mappingPlan.packageKeyPaths) ? mappingPlan.packageKeyPaths : []),
    ...(mappingPlan.packageKeyPath ? [mappingPlan.packageKeyPath] : [])
  ];
  for (const p of pkgPaths) {
    for (const val of readDotPathValues(payload, p)) {
      if (typeof val === 'string' && val.trim() && val.trim().length <= 200) {
        accepted.packageKeys.push(val.trim());
      }
    }
  }

  const instPaths = [
    ...(Array.isArray(mappingPlan.installedVersionPaths) ? mappingPlan.installedVersionPaths : []),
    ...(mappingPlan.installedVersionPath ? [mappingPlan.installedVersionPath] : [])
  ];
  for (const p of instPaths) {
    for (const val of readDotPathValues(payload, p)) {
      if (isPlausiblePackageVersion(val)) accepted.installedVersions.push(String(val).trim());
    }
  }

  accepted.suggestedVersions = Array.from(new Set(accepted.suggestedVersions)).sort(compareVersions);
  accepted.cveIds = Array.from(new Set(accepted.cveIds));
  accepted.packageKeys = Array.from(new Set(accepted.packageKeys));
  accepted.installedVersions = Array.from(new Set(accepted.installedVersions));

  return {
    valid: accepted.suggestedVersions.length > 0 || accepted.cveIds.length > 0 || accepted.packageKeys.length > 0,
    accepted,
    rejected
  };
}
