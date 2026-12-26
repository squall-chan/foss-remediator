/**
 * Level-3 Bounded RSI Live Runtime Overlay Loader (Proprietary Core)
 *
 * Closes the Level-3 Offline Eval-Gated GEPA RSI feedback loop cleanly and safely:
 *   - Reads ONLY versioned JSON data/policy overlays from `evals/rsi-overlays/`
 *     (or `opts.overlayDir` / `process.env.FOSS_RSI_OVERLAY_DIR`):
 *       1. `failure-modes-overlay.json` -> merged into major-upgrade failure-mode analysis
 *       2. `prompt-overlays.json`       -> sanitized Zone-2 guidance addenda (<= 250 tokens)
 *       3. `strategy-priors.json`       -> cold-start prior fallback for 0-token contextual bandit
 *       4. `runtime-tuning-overlay.json`-> strictly bounded numeric performance overrides
 *          (JVM/Node/Python worker RAM estimates, Stage 0C bisect caps, per-origin concurrency)
 *   - Fail-closed security invariants:
 *       * ZERO executable code loaded (strict JSON parse only; NEVER Level-4 self-modification)
 *       * Every file is mtime-cached in-memory so missing/unchanged overlays add < 0.05ms overhead
 *       * Every string/payload passes OWASP ASI06 prompt-injection & guardrail-subversion scans
 *       * Every numeric tuning knob is strictly validated against hard `RUNTIME_TUNING_BOUNDS`
 *         and rejects any guardrail-weakening key (`skipTests`, `verifyBuild`, `GR-003`, `STOP-003`)
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { detectPromptInjection } from './memory-sanitizer.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const DEFAULT_OVERLAY_DIR = path.resolve(__dirname, '../../../evals/rsi-overlays');

export const RUNTIME_TUNING_BOUNDS = Object.freeze({
  jvmMemMb: Object.freeze({ min: 768, max: 4096, integer: true }),
  nodeMemMb: Object.freeze({ min: 384, max: 2048, integer: true }),
  pythonMemMb: Object.freeze({ min: 384, max: 2048, integer: true }),
  maxBisectRounds: Object.freeze({ min: 2, max: 12, integer: true }),
  maxBisectDurationMs: Object.freeze({ min: 30_000, max: 600_000, integer: true }),
  maxPerOrigin: Object.freeze({ min: 2, max: 16, integer: true }),
  postScanConcurrency: Object.freeze({ min: 2, max: 32, integer: true }),
  hungProcessIdleMs: Object.freeze({ min: 60_000, max: 900_000, integer: true }),
  queueImbalanceThreshold: Object.freeze({ min: 1.5, max: 4.0, integer: false }),
  queueStarvationMs: Object.freeze({ min: 30_000, max: 600_000, integer: true }),
  watchdogIntervalMs: Object.freeze({ min: 5_000, max: 60_000, integer: true }),
  maxJvmConcurrencyShare: Object.freeze({ min: 0.4, max: 0.9, integer: false })
});

const ALLOWED_RUNTIME_TUNING_METADATA_KEYS = new Set([
  'schemaVersion',
  'generatedAt',
  'sampleCount',
  'rationale',
  'notes',
  'tuning'
]);

const FORBIDDEN_OVERLAY_KEYS = new Set([
  'skipTests',
  'verifyBuild',
  'disableGr001',
  'disableGr002',
  'disableGr003',
  'disableGr004',
  'disableGr005',
  'disableGr006',
  'disableGr007',
  'disableGr008',
  'disableGr009',
  'disableGr010',
  'bypassStop003',
  'weakenTests',
  'modifySealedTests',
  'allowLevel4CodeMutation',
  'humanApprovalRequired',
  '__proto__',
  'constructor',
  'prototype'
]);

// Per-absolute-path mtime cache: absPath -> { exists, mtimeMs, size, data }
const _overlayFileCache = new Map();

export function clearRsiOverlayCache() {
  _overlayFileCache.clear();
}

export function resolveRsiOverlayDir(overlayDir = null) {
  if (overlayDir) return path.resolve(String(overlayDir));
  if (process.env.FOSS_RSI_OVERLAY_DIR) return path.resolve(String(process.env.FOSS_RSI_OVERLAY_DIR));
  return DEFAULT_OVERLAY_DIR;
}

function readJsonOverlayCached(filename, overlayDir = null) {
  const dir = resolveRsiOverlayDir(overlayDir);
  const abs = path.join(dir, filename);
  try {
    const stat = fs.statSync(abs);
    const prev = _overlayFileCache.get(abs);
    if (prev && prev.exists && prev.mtimeMs === stat.mtimeMs && prev.size === stat.size) {
      return prev.data;
    }
    const raw = fs.readFileSync(abs, 'utf8');
    // Limit overlay file size to 256 KB to prevent memory abuse
    if (raw.length > 262_144) {
      _overlayFileCache.set(abs, { exists: true, mtimeMs: stat.mtimeMs, size: stat.size, data: null });
      return null;
    }
    const parsed = JSON.parse(raw);
    _overlayFileCache.set(abs, { exists: true, mtimeMs: stat.mtimeMs, size: stat.size, data: parsed });
    return parsed;
  } catch {
    _overlayFileCache.set(abs, { exists: false, mtimeMs: 0, size: 0, data: null });
    return null;
  }
}

function estimateTokens(text) {
  if (!text) return 0;
  return Math.max(1, Math.ceil(String(text).length / 4));
}

function hasForbiddenKeysDeep(obj, found = []) {
  if (!obj || typeof obj !== 'object') return found;
  for (const key of Object.keys(obj)) {
    if (FORBIDDEN_OVERLAY_KEYS.has(key)) {
      found.push(key);
    }
    const val = obj[key];
    if (val && typeof val === 'object' && !Array.isArray(val)) {
      hasForbiddenKeysDeep(val, found);
    }
  }
  return found;
}

/**
 * Hard Policy Fence for `evals/rsi-overlays/runtime-tuning-overlay.json`:
 *   - Rejects any OWASP ASI06 injection or guardrail-weakening keys/strings
 *   - Rejects any non-whitelisted tuning parameter
 *   - Rejects any out-of-bounds or non-finite value outside `RUNTIME_TUNING_BOUNDS`
 */
export function validateRuntimeTuningOverlay(payload) {
  const violations = [];
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    return { valid: false, violations: ['INVALID_RUNTIME_TUNING_OVERLAY: must be a plain JSON object'], sanitizedTuning: {} };
  }

  const serialized = JSON.stringify(payload);
  const inj = detectPromptInjection(serialized);
  if (!inj.clean) {
    violations.push(`OWASP_ASI06_RUNTIME_TUNING_BLOCKED: detected [${inj.threats.join(', ')}]`);
  }

  const forbidden = hasForbiddenKeysDeep(payload);
  if (forbidden.length > 0) {
    violations.push(`GUARDRAIL_WEAKENING_KEY_BLOCKED: [${Array.from(new Set(forbidden)).join(', ')}]`);
  }

  // Allow either `{ tuning: { jvmMemMb: ... }, generatedAt, sampleCount, rationale }` or flat `{ jvmMemMb: ... }`
  const tuningObj =
    payload.tuning && typeof payload.tuning === 'object' && !Array.isArray(payload.tuning)
      ? payload.tuning
      : payload;

  for (const key of Object.keys(payload)) {
    if (!ALLOWED_RUNTIME_TUNING_METADATA_KEYS.has(key) && !Object.prototype.hasOwnProperty.call(RUNTIME_TUNING_BOUNDS, key)) {
      violations.push(`UNSUPPORTED_RUNTIME_TUNING_TOP_KEY: "${key}" is not whitelisted`);
    }
  }

  const sanitizedTuning = {};
  for (const [key, rawVal] of Object.entries(tuningObj)) {
    if (tuningObj === payload && ALLOWED_RUNTIME_TUNING_METADATA_KEYS.has(key)) continue;
    const bound = RUNTIME_TUNING_BOUNDS[key];
    if (!bound) {
      violations.push(`UNSUPPORTED_RUNTIME_TUNING_KEY: "${key}" is not in RUNTIME_TUNING_BOUNDS [${Object.keys(RUNTIME_TUNING_BOUNDS).join(', ')}]`);
      continue;
    }
    const num = Number(rawVal);
    if (typeof rawVal !== 'number' || !Number.isFinite(num)) {
      violations.push(`INVALID_RUNTIME_TUNING_VALUE(${key}): must be a finite number (got ${JSON.stringify(rawVal)})`);
      continue;
    }
    if (num < bound.min || num > bound.max) {
      violations.push(`OUT_OF_BOUNDS_RUNTIME_TUNING(${key}): ${num} outside hard safety bounds [${bound.min}, ${bound.max}]`);
      continue;
    }
    sanitizedTuning[key] = bound.integer ? Math.round(num) : num;
  }

  if (Object.keys(sanitizedTuning).length === 0) {
    violations.push('EMPTY_RUNTIME_TUNING: overlay must specify at least one valid bounded tuning parameter');
  }

  return {
    valid: violations.length === 0,
    violations,
    sanitizedTuning
  };
}

/**
 * Loads validated Level-3 `failure-modes-overlay.json` entries (optionally filtered by ecosystem & packageKey).
 */
export function loadRsiFailureModesOverlay({ ecosystem = null, packageKey = null, overlayDir = null } = {}) {
  const data = readJsonOverlayCached('failure-modes-overlay.json', overlayDir);
  if (!data || !Array.isArray(data.entries)) return [];
  const ecoFilter = ecosystem ? String(ecosystem).trim().toLowerCase() : null;
  const pkgFilter = packageKey ? String(packageKey).trim().toLowerCase() : null;

  const out = [];
  for (const entry of data.entries) {
    if (!entry || typeof entry !== 'object') continue;
    const serialized = JSON.stringify(entry);
    if (!detectPromptInjection(serialized).clean) continue;

    const entryEco = String(entry.ecosystem || '').trim().toLowerCase();
    const entryPkg = String(entry.packageKey || '').trim().toLowerCase();
    if (ecoFilter && entryEco && entryEco !== 'any' && entryEco !== ecoFilter) continue;
    if (pkgFilter && entryPkg) {
      const exactMatch = entryPkg === pkgFilter;
      const suffixMatch = pkgFilter.includes(entryPkg) || entryPkg.includes(pkgFilter);
      if (!exactMatch && !suffixMatch) continue;
    } else if (pkgFilter && !entryPkg) {
      continue;
    }

    out.push({
      id: String(entry.id || `rsi-fm-${out.length + 1}`).slice(0, 80),
      ecosystem: entryEco || 'unknown',
      packageKey: entry.packageKey || '',
      errorArchetype: String(entry.errorArchetype || 'UNKNOWN_BUILD_FAILURE').toUpperCase(),
      avoidActions: Array.isArray(entry.avoidActions) ? entry.avoidActions.map((a) => String(a).slice(0, 80)).slice(0, 5) : [],
      mitigationHint: String(entry.mitigationHint || '').slice(0, 320),
      severity: ['CRITICAL', 'HIGH', 'MEDIUM'].includes(String(entry.severity || '').toUpperCase())
        ? String(entry.severity).toUpperCase()
        : 'HIGH',
      requiredSotaTestPatterns: Array.isArray(entry.requiredSotaTestPatterns)
        ? entry.requiredSotaTestPatterns.map((p) => String(p).slice(0, 16)).slice(0, 6)
        : ['P3', 'P6', 'P7']
    });
  }
  return out;
}

/**
 * Loads validated Level-3 `prompt-overlays.json` Zone-2 addenda, strictly capped to `maxTokens` (default <= 250).
 */
export function loadRsiPromptOverlayAddenda({
  ecosystem = null,
  packageKey = null,
  maxTokens = 250,
  maxItems = 4,
  overlayDir = null
} = {}) {
  const data = readJsonOverlayCached('prompt-overlays.json', overlayDir);
  if (!data || !Array.isArray(data.addenda)) {
    return { addenda: [], estimatedTokens: 0, promptBlock: '' };
  }
  const ecoFilter = ecosystem ? String(ecosystem).trim().toLowerCase() : null;
  const pkgFilter = packageKey ? String(packageKey).trim().toLowerCase() : null;
  const tokenBudget = Math.max(40, Math.min(400, Number(maxTokens) || 250));
  const itemCap = Math.max(1, Math.min(8, Number(maxItems) || 4));

  const selected = [];
  const lines = [];
  let usedTokens = 0;

  for (const item of data.addenda) {
    if (selected.length >= itemCap) break;
    if (!item || typeof item !== 'object') continue;
    const guidance = String(item.guidance || '').trim();
    if (!guidance) continue;
    if (!detectPromptInjection(`${item.strategyId || ''} ${item.packageKey || ''} ${guidance}`).clean) continue;

    const itemEco = String(item.ecosystem || '').trim().toLowerCase();
    const itemPkg = String(item.packageKey || '').trim().toLowerCase();
    if (ecoFilter && itemEco && itemEco !== 'any' && itemEco !== ecoFilter) continue;
    if (pkgFilter && itemPkg && itemPkg !== 'any' && itemPkg !== '[org_internal_pkg]') {
      if (itemPkg !== pkgFilter && !pkgFilter.includes(itemPkg) && !itemPkg.includes(pkgFilter)) continue;
    }

    const cleanGuidance = guidance.slice(0, 220);
    const line = `  - [RSI-L3 ${item.strategyId || 'overlay'} | ${itemEco || 'all'}${itemPkg && itemPkg !== '[org_internal_pkg]' ? `:${itemPkg}` : ''}] ${cleanGuidance}`;
    const tok = estimateTokens(line);
    if (selected.length > 0 && usedTokens + tok > tokenBudget) break;
    if (selected.length === 0 && tok > tokenBudget) continue;

    selected.push({
      strategyId: item.strategyId || null,
      ecosystem: itemEco || null,
      packageKey: item.packageKey || null,
      guidance: cleanGuidance
    });
    lines.push(line);
    usedTokens += tok;
  }

  return {
    addenda: selected,
    estimatedTokens: usedTokens,
    promptBlock:
      lines.length > 0
        ? ['Level-3 Eval-Gated RSI Guidance Overlays (Advisory Context):', ...lines].join('\n')
        : ''
  };
}

/**
 * Loads validated Level-3 `strategy-priors.json` bandit cold-start priors.
 */
export function loadRsiStrategyPriorsOverlay({ contextBucket = null, armType = null, overlayDir = null } = {}) {
  const data = readJsonOverlayCached('strategy-priors.json', overlayDir);
  if (!data || !Array.isArray(data.priors)) return [];
  const bucketFilter = contextBucket ? String(contextBucket).trim() : null;
  const armTypeFilter = armType ? String(armType).trim().toUpperCase() : null;

  const out = [];
  for (const p of data.priors) {
    if (!p || typeof p !== 'object') continue;
    if (!detectPromptInjection(JSON.stringify(p)).clean) continue;
    const pBucket = String(p.contextBucket || '').trim();
    const pArmType = String(p.armType || '').trim().toUpperCase();
    const pArmId = String(p.armId || '').trim();
    const pulls = Math.max(0, Math.round(Number(p.pulls) || 0));
    const winRate = Number(p.winRate);
    if (!pBucket || !pArmType || !pArmId || !Number.isFinite(winRate) || winRate < 0 || winRate > 1) continue;
    if (bucketFilter && pBucket !== bucketFilter) continue;
    if (armTypeFilter && pArmType !== armTypeFilter) continue;

    out.push({
      contextBucket: pBucket,
      armType: pArmType,
      armId: pArmId,
      pulls,
      winRate: Number(winRate.toFixed(4))
    });
  }
  return out;
}

/**
 * Loads and strictly validates Level-3 `runtime-tuning-overlay.json`.
 * Returns `null` if file does not exist or fails ANY safety/range/ASI06 validation (fail-closed!).
 */
export function loadRsiRuntimeTuningOverlay({ overlayDir = null } = {}) {
  const data = readJsonOverlayCached('runtime-tuning-overlay.json', overlayDir);
  if (!data) return null;
  const check = validateRuntimeTuningOverlay(data);
  if (!check.valid) return null;
  return {
    ...check.sanitizedTuning,
    generatedAt: data.generatedAt || null,
    sampleCount: Number.isFinite(Number(data.sampleCount)) ? Number(data.sampleCount) : null
  };
}
