import { spawnAsync } from './exec-async.mjs';

export const RETRYABLE_HTTP_STATUSES = new Set([408, 429, 500, 502, 503, 504]);
export const FAIL_FAST_HTTP_STATUSES = new Set([400, 401, 403, 404, 405, 422]);

const HARD_UNREACHABLE_CODES = new Set([
  'ENOTFOUND',
  'ECONNREFUSED',
  'EHOSTUNREACH',
  'ENETUNREACH',
  'EACCES',
  'EPERM'
]);

const TRANSIENT_NETWORK_CODES = new Set([
  'ECONNRESET',
  'ETIMEDOUT',
  'EPIPE',
  'EAI_AGAIN',
  'ECONNABORTED',
  'UND_ERR_SOCKET',
  'UND_ERR_CONNECT_TIMEOUT',
  'UND_ERR_HEADERS_TIMEOUT',
  'UND_ERR_BODY_TIMEOUT'
]);

export const TRANSIENT_SUBPROCESS_RE =
  /(?:\b(?:429|500|502|503|504)\b|connection\s+reset|read\s+timed?\s*out|could\s+not\s+transfer\s+artifact|etimedout|econnreset|eai_again|rpc\s+failed|tls\s+handshake\s+timeout|socket\s+hang\s+up|service\s+unavailable|bad\s+gateway|gateway\s+timeout|too\s+many\s+requests|temporary\s+failure\s+in\s+name\s+resolution|remote\s+end\s+hung\s+up\s+unexpectedly|early\s+eof|unable\s+to\s+access.*(?:502|503|504|timed\s*out))/i;

export const DETERMINISTIC_BUILD_ERROR_RE =
  /(?:compilation\s+error|cannot\s+find\s+symbol|assertionerror|syntaxerror|modulenotfounderror|importerror|typeerror|referenceerror|quarantin|403\s+forbidden|401\s+unauthorized|enoent|command\s+not\s+found|is\s+not\s+recognized\s+as\s+an\s+internal)/i;

const INFRA_PRESSURE_RE =
  /(?:timed_out_retryable|infra_error_retryable|app_timeout|\b(?:429|502|503|504)\b|rate\s*limit|too\s+many\s+requests|throttl|service\s+unavailable|bad\s+gateway|gateway\s+timeout|econnreset|etimedout|epipe|eai_again|socket\s+hang\s+up|connection\s+reset|read\s+timed?\s*out|could\s+not\s+transfer\s+artifact|rpc\s+failed|tls\s+handshake\s+timeout|enomem|outofmemoryerror|out\s+of\s+memory|java\s+heap\s+space|gc\s+overhead\s+limit|sqlite_busy|sqlite_locked|index\.lock|ebusy|elocked|database\s+is\s+locked|timed?\s*out\s+after)/i;

export function extractOrigin(urlOrOrigin) {
  const raw = String(urlOrOrigin || '').trim();
  if (!raw) return null;
  try {
    return new URL(raw).origin;
  } catch {
    return raw;
  }
}

export function defaultSleep(ms, signal = null) {
  const delay = Math.max(0, Number(ms) || 0);
  if (delay <= 0) return Promise.resolve();
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      const err = new Error('Operation aborted during retry backoff');
      err.name = 'AbortError';
      reject(err);
      return;
    }
    const onAbort = () => {
      clearTimeout(timer);
      const err = new Error('Operation aborted during retry backoff');
      err.name = 'AbortError';
      reject(err);
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener?.('abort', onAbort);
      resolve();
    }, delay);
    if (typeof timer.unref === 'function') {
      // Keep event loop alive only when needed? No — active retry sleeps MUST keep promise chain alive,
      // so do NOT unref retry backoff timers.
    }
    signal?.addEventListener?.('abort', onAbort, { once: true });
  });
}

/**
 * Parses an HTTP `Retry-After` header (delta seconds OR HTTP date) into milliseconds,
 * clamped to `[0, maxDelayMs]`.
 */
export function parseRetryAfterMs(headerValue, { maxDelayMs = 15000, nowMs = Date.now() } = {}) {
  if (headerValue == null) return null;
  const str = String(headerValue).trim();
  if (!str) return null;
  if (/^\d+(?:\.\d+)?$/.test(str)) {
    const secs = Number(str);
    if (Number.isFinite(secs) && secs >= 0) {
      return Math.min(maxDelayMs, Math.round(secs * 1000));
    }
  }
  const parsedDate = Date.parse(str);
  if (!Number.isNaN(parsedDate)) {
    return Math.min(maxDelayMs, Math.max(0, parsedDate - nowMs));
  }
  return null;
}

/**
 * Computes full-jitter exponential backoff: `random() * min(maxDelayMs, baseDelayMs * 2^(attempt-1))`
 * with a small minimum floor so retries never spin at 0ms under burst load.
 */
export function computeJitterBackoffMs(
  attempt,
  { baseDelayMs = 300, maxDelayMs = 4000, retryAfterMs = null, randomFn = Math.random } = {}
) {
  if (retryAfterMs != null && retryAfterMs >= 0) {
    return Math.min(maxDelayMs, Math.max(0, Math.round(retryAfterMs)));
  }
  const exp = Math.min(maxDelayMs, baseDelayMs * Math.pow(2, Math.max(0, attempt - 1)));
  const floor = Math.min(exp, Math.round(baseDelayMs * 0.25));
  const jitter = Math.floor(randomFn() * Math.max(1, exp - floor));
  return Math.min(maxDelayMs, floor + jitter);
}

/**
 * Classifies an HTTP status code or thrown network error into retryable vs fail-fast vs hard-unreachable.
 */
export function classifyHttpFailure({ status = null, error = null } = {}) {
  if (status != null) {
    const code = Number(status);
    if (RETRYABLE_HTTP_STATUSES.has(code)) {
      return {
        retryable: true,
        hardUnreachable: false,
        isTimeout: code === 408 || code === 504,
        failureCategory: 'INFRA_PRESSURE',
        reason: `HTTP ${code}`
      };
    }
    if (FAIL_FAST_HTTP_STATUSES.has(code)) {
      return {
        retryable: false,
        hardUnreachable: false,
        isTimeout: false,
        failureCategory: 'APP_DETERMINISTIC',
        reason: `HTTP ${code}`
      };
    }
    return {
      retryable: code >= 500,
      hardUnreachable: false,
      isTimeout: false,
      failureCategory: code >= 500 ? 'INFRA_PRESSURE' : 'APP_DETERMINISTIC',
      reason: `HTTP ${code}`
    };
  }

  const code = String(error?.code || error?.cause?.code || '').toUpperCase();
  const msg = String(error?.message || error || '');
  const isAbort = error?.name === 'AbortError' || /timed?\s*out|abort/i.test(msg);

  if (HARD_UNREACHABLE_CODES.has(code) || /enotfound|econnrefused|ehostunreach|enetunreach/i.test(msg)) {
    return {
      retryable: false,
      hardUnreachable: true,
      isTimeout: false,
      failureCategory: 'INFRA_PRESSURE',
      reason: code || msg.slice(0, 120)
    };
  }

  if (isAbort) {
    return {
      retryable: true,
      hardUnreachable: false,
      isTimeout: true,
      failureCategory: 'INFRA_PRESSURE',
      reason: 'timeout'
    };
  }

  if (
    TRANSIENT_NETWORK_CODES.has(code) ||
    /econnreset|etimedout|epipe|eai_again|socket\s+hang\s+up|fetch\s+failed|network/i.test(msg)
  ) {
    return {
      retryable: true,
      hardUnreachable: false,
      isTimeout: code === 'ETIMEDOUT',
      failureCategory: 'INFRA_PRESSURE',
      reason: code || msg.slice(0, 120)
    };
  }

  return {
    retryable: false,
    hardUnreachable: false,
    isTimeout: false,
    failureCategory: 'APP_DETERMINISTIC',
    reason: msg.slice(0, 120)
  };
}

/**
 * Classifies an application/worker execution outcome for AIMD concurrency control and deferred tail re-queue:
 * - `INFRA_PRESSURE`: transient 429/502/503/504, timeout, network reset, OOM -> triggers AIMD throttle & deferred retry
 * - `APP_DETERMINISTIC`: normal compile error, unit test failure, or single-package 403 Nexus quarantine -> NEVER collapses concurrency!
 */
export function classifyFailureKind({
  status = null,
  buildStatus = null,
  error = null,
  buildDetail = null,
  stderr = null,
  stdout = null,
  timedOut = false,
  failureCategory = null
} = {}) {
  if (failureCategory === 'INFRA_PRESSURE' || failureCategory === 'APP_DETERMINISTIC') {
    return {
      category: failureCategory,
      retryable: failureCategory === 'INFRA_PRESSURE',
      reason: String(error || buildDetail || buildStatus || failureCategory).slice(0, 180)
    };
  }

  if (
    timedOut ||
    status === 'TIMED_OUT_RETRYABLE' ||
    status === 'INFRA_ERROR_RETRYABLE' ||
    buildStatus === 'TIMED_OUT_RETRYABLE' ||
    buildStatus === 'INFRA_ERROR_RETRYABLE'
  ) {
    return {
      category: 'INFRA_PRESSURE',
      retryable: true,
      reason: String(error || buildDetail || 'App execution timed out or hit transient infra failure').slice(0, 180)
    };
  }

  const combined = [error, buildDetail, stderr, stdout].filter(Boolean).join(' ');
  if (INFRA_PRESSURE_RE.test(combined)) {
    return {
      category: 'INFRA_PRESSURE',
      retryable: true,
      reason: combined.slice(0, 180)
    };
  }

  // Deterministic app build failures, test assertion failures, and single-package 403 quarantines
  // must NOT collapse portfolio-wide AIMD concurrency!
  if (
    buildStatus === 'BUILD_FAILED' ||
    buildStatus === 'BUILD_BLOCKED_QUARANTINE' ||
    DETERMINISTIC_BUILD_ERROR_RE.test(combined)
  ) {
    return {
      category: 'APP_DETERMINISTIC',
      retryable: false,
      reason: String(error || buildDetail || buildStatus || 'deterministic application build/test failure').slice(0, 180)
    };
  }

  if (status && status !== 'COMPLETED') {
    return {
      category: 'APP_DETERMINISTIC',
      retryable: false,
      reason: String(error || buildDetail || status).slice(0, 180)
    };
  }

  return {
    category: 'HEALTHY',
    retryable: false,
    reason: 'ok'
  };
}

/**
 * 3-State Origin Circuit Breaker (`CLOSED -> OPEN -> HALF_OPEN`) with per-origin `429`/`503` pause window.
 *
 * - Hard unreachable errors (`ENOTFOUND`, `ECONNREFUSED`) trip immediately to `OPEN` (0ms fast-fail in air-gapped sandboxes).
 * - Transient failures (`502`/`503`/`504`/`429`/`ECONNRESET`/timeout) trip to `OPEN` after `transientFailureThreshold` consecutive failures.
 * - After `cooldownMs` elapses (exponentially backing off `30s -> 60s -> 120s`), transitions to `HALF_OPEN`
 *   and allows ONE single probe request; if it succeeds, automatically restores `CLOSED` for all remaining apps!
 * - Backward-compatible with legacy `Set` checks (`.has(origin)` / `.add(origin)` / `.values()`).
 */
export class OriginCircuitBreaker {
  constructor({
    transientFailureThreshold = 3,
    hardFailureThreshold = 1,
    baseCooldownMs = 30_000,
    maxCooldownMs = 120_000,
    halfOpenMaxInFlight = 1,
    nowFn = () => Date.now(),
    onStateChange = null
  } = {}) {
    this.transientFailureThreshold = Math.max(1, Number(transientFailureThreshold) || 3);
    this.hardFailureThreshold = Math.max(1, Number(hardFailureThreshold) || 1);
    this.baseCooldownMs = Math.max(10, Number(baseCooldownMs) || 30_000);
    this.maxCooldownMs = Math.max(this.baseCooldownMs, Number(maxCooldownMs) || 120_000);
    this.halfOpenMaxInFlight = Math.max(1, Number(halfOpenMaxInFlight) || 1);
    this.nowFn = nowFn;
    this.onStateChange = typeof onStateChange === 'function' ? onStateChange : null;
    this.origins = new Map();
    this.events = [];
  }

  _getOrCreate(origin) {
    const key = extractOrigin(origin);
    if (!key) return null;
    let rec = this.origins.get(key);
    if (!rec) {
      rec = {
        origin: key,
        state: 'CLOSED',
        consecutiveFailures: 0,
        openCount: 0,
        openedAt: 0,
        cooldownMs: this.baseCooldownMs,
        nextProbeAt: 0,
        halfOpenInFlight: 0,
        pausedUntil: 0,
        lastReason: null,
        totalFailures: 0,
        totalSuccesses: 0,
        recoveries: 0
      };
      this.origins.set(key, rec);
    }
    return rec;
  }

  _emit(origin, fromState, toState, reason) {
    if (fromState === toState) return;
    const ev = {
      at: new Date(this.nowFn()).toISOString(),
      origin,
      from: fromState,
      to: toState,
      reason: reason || null
    };
    this.events.push(ev);
    if (this.onStateChange) {
      try {
        this.onStateChange(ev);
      } catch {
        // never break caller
      }
    }
  }

  /**
   * Checks whether a request to `origin` is permitted right now.
   * When `reserveProbe: true`, transitions `OPEN -> HALF_OPEN` and reserves a single probe slot.
   */
  canAttempt(origin, { reserveProbe = false } = {}) {
    const rec = this._getOrCreate(origin);
    if (!rec) return { allowed: true, state: 'CLOSED', isProbe: false, retryInMs: 0 };
    const now = this.nowFn();

    if (rec.state === 'CLOSED') {
      return { allowed: true, state: 'CLOSED', isProbe: false, retryInMs: 0 };
    }

    if (rec.state === 'OPEN') {
      if (now >= rec.nextProbeAt) {
        if (reserveProbe) {
          this._emit(rec.origin, 'OPEN', 'HALF_OPEN', 'cooldown elapsed; probing origin recovery');
          rec.state = 'HALF_OPEN';
          rec.halfOpenInFlight = 1;
        }
        return { allowed: true, state: 'HALF_OPEN', isProbe: true, retryInMs: 0 };
      }
      return {
        allowed: false,
        state: 'OPEN',
        isProbe: false,
        retryInMs: Math.max(0, rec.nextProbeAt - now)
      };
    }

    // HALF_OPEN: allow at most `halfOpenMaxInFlight` concurrent probes
    if (rec.halfOpenInFlight < this.halfOpenMaxInFlight) {
      if (reserveProbe) rec.halfOpenInFlight += 1;
      return { allowed: true, state: 'HALF_OPEN', isProbe: true, retryInMs: 0 };
    }
    return {
      allowed: false,
      state: 'HALF_OPEN',
      isProbe: false,
      retryInMs: Math.max(50, Math.min(1000, Math.round(rec.cooldownMs / 4)))
    };
  }

  recordSuccess(origin) {
    const rec = this._getOrCreate(origin);
    if (!rec) return;
    const prev = rec.state;
    rec.totalSuccesses += 1;
    rec.consecutiveFailures = 0;
    rec.halfOpenInFlight = 0;
    rec.openCount = 0;
    rec.cooldownMs = this.baseCooldownMs;
    rec.nextProbeAt = 0;
    rec.pausedUntil = 0;
    rec.lastReason = null;
    rec.state = 'CLOSED';
    if (prev !== 'CLOSED') {
      rec.recoveries += 1;
      this._emit(rec.origin, prev, 'CLOSED', 'origin probe succeeded; circuit restored');
    }
  }

  recordFailure(origin, { hard = false, retryAfterMs = 0, reason = '' } = {}) {
    const rec = this._getOrCreate(origin);
    if (!rec) return;
    const now = this.nowFn();
    const prev = rec.state;
    rec.totalFailures += 1;
    rec.consecutiveFailures += 1;
    rec.lastReason = reason || rec.lastReason;
    if (rec.halfOpenInFlight > 0) {
      rec.halfOpenInFlight = Math.max(0, rec.halfOpenInFlight - 1);
    }

    if (retryAfterMs > 0) {
      rec.pausedUntil = Math.max(rec.pausedUntil, now + retryAfterMs);
    }

    const shouldOpen =
      prev === 'HALF_OPEN' ||
      (hard && rec.consecutiveFailures >= this.hardFailureThreshold) ||
      rec.consecutiveFailures >= this.transientFailureThreshold;

    if (shouldOpen) {
      rec.openCount += 1;
      const backoff = Math.min(
        this.maxCooldownMs,
        this.baseCooldownMs * Math.pow(2, Math.max(0, rec.openCount - 1))
      );
      rec.cooldownMs = Math.max(backoff, retryAfterMs || 0);
      rec.openedAt = now;
      rec.nextProbeAt = now + rec.cooldownMs;
      rec.state = 'OPEN';
      this._emit(rec.origin, prev, 'OPEN', reason || (hard ? 'hard unreachable error' : 'transient failure threshold reached'));
    }
  }

  pauseOrigin(origin, delayMs) {
    const rec = this._getOrCreate(origin);
    if (!rec) return;
    const d = Math.max(0, Number(delayMs) || 0);
    if (d > 0) {
      rec.pausedUntil = Math.max(rec.pausedUntil, this.nowFn() + d);
    }
  }

  getPauseRemainingMs(origin) {
    const rec = this._getOrCreate(origin);
    if (!rec) return 0;
    return Math.max(0, rec.pausedUntil - this.nowFn());
  }

  getOriginState(origin) {
    const key = extractOrigin(origin);
    const rec = key ? this.origins.get(key) : null;
    if (!rec) return { origin: key, state: 'CLOSED', consecutiveFailures: 0, recoveries: 0 };
    const check = this.canAttempt(key, { reserveProbe: false });
    return {
      origin: rec.origin,
      state: check.state,
      consecutiveFailures: rec.consecutiveFailures,
      totalFailures: rec.totalFailures,
      totalSuccesses: rec.totalSuccesses,
      recoveries: rec.recoveries,
      retryInMs: check.retryInMs,
      lastReason: rec.lastReason
    };
  }

  // Backward-compatible Set-like interface so legacy callers (`unreachableOrigins.has(o)` / `.add(o)` / `Array.from(...)`) keep working!
  has(origin) {
    return !this.canAttempt(origin, { reserveProbe: false }).allowed;
  }

  add(origin, opts = { hard: true }) {
    this.recordFailure(origin, opts);
    return this;
  }

  [Symbol.iterator]() {
    const openOrigins = [];
    for (const key of this.origins.keys()) {
      if (!this.canAttempt(key, { reserveProbe: false }).allowed) {
        openOrigins.push(key);
      }
    }
    return openOrigins[Symbol.iterator]();
  }

  getSummary() {
    const origins = {};
    for (const key of this.origins.keys()) {
      origins[key] = this.getOriginState(key);
    }
    return {
      origins,
      openOrigins: Array.from(this),
      transitions: this.events.slice(-30)
    };
  }
}

/**
 * Wraps either an `OriginCircuitBreaker`, a legacy `Set<string>`, or `null` into a uniform breaker adapter.
 */
export function adaptCircuitBreaker(breakerOrSet) {
  if (!breakerOrSet) return null;
  if (typeof breakerOrSet.canAttempt === 'function' && typeof breakerOrSet.recordFailure === 'function') {
    return breakerOrSet;
  }
  if (typeof breakerOrSet.has === 'function' && typeof breakerOrSet.add === 'function') {
    return {
      isLegacySet: true,
      canAttempt(origin) {
        const key = extractOrigin(origin);
        const blocked = Boolean(key && breakerOrSet.has(key));
        return { allowed: !blocked, state: blocked ? 'OPEN' : 'CLOSED', isProbe: false, retryInMs: 0 };
      },
      recordSuccess() {
        // Legacy Set does not track recoveries
      },
      recordFailure(origin, { hard = false } = {}) {
        const key = extractOrigin(origin);
        if (key && hard) breakerOrSet.add(key);
      },
      pauseOrigin() {},
      getPauseRemainingMs() {
        return 0;
      }
    };
  }
  return null;
}

/**
 * Shared resilient HTTP client with:
 * - 3-state `OriginCircuitBreaker` (`CLOSED -> OPEN -> HALF_OPEN`)
 * - Full-jitter exponential backoff + HTTP `Retry-After` honoring on `408`/`429`/`500`/`502`/`503`/`504` & transient socket resets
 * - Per-origin `429`/`503` pause governor across concurrent workers
 * - Strict fail-fast (0 retries) on `400`/`401`/`403`/`404` and hard `ENOTFOUND`/`ECONNREFUSED`
 * - Total wall-clock budget enforcement so retries NEVER blow past the 10s Sonatype IQ failover SLA!
 */
export async function fetchWithResilience(
  url,
  init = {},
  {
    fetchImpl = globalThis.fetch,
    timeoutMs = 10_000,
    totalBudgetMs = null,
    maxAttempts = 3,
    baseDelayMs = 300,
    maxDelayMs = 4000,
    retryOnTimeout = false,
    tripBreakerOnTimeout = false,
    circuitBreaker = null,
    signal = null,
    sleepFn = defaultSleep,
    randomFn = Math.random,
    onRetry = null
  } = {}
) {
  if (typeof fetchImpl !== 'function') {
    throw new Error('HTTP fetch implementation is unavailable');
  }
  const breaker = adaptCircuitBreaker(circuitBreaker);
  const origin = extractOrigin(url);
  const startedAt = Date.now();
  const effectiveBudgetMs = totalBudgetMs != null ? Math.max(timeoutMs, Number(totalBudgetMs)) : Math.max(timeoutMs, 100);
  const attemptsCap = Math.max(1, Number(maxAttempts) || 1);

  let reservedHalfOpenProbe = false;
  if (breaker && origin) {
    const gate = breaker.canAttempt(origin, { reserveProbe: true });
    if (!gate.allowed) {
      const err = new Error(`Circuit breaker ${gate.state} for origin ${origin} (retry in ${gate.retryInMs}ms)`);
      err.code = 'CIRCUIT_OPEN';
      err.circuitOpen = true;
      err.origin = origin;
      err.retryInMs = gate.retryInMs;
      throw err;
    }
    reservedHalfOpenProbe = gate.state === 'HALF_OPEN';
  }

  let lastResponse = null;
  let lastError = null;
  let breakerNotified = false;

  try {
  for (let attempt = 1; attempt <= attemptsCap; attempt++) {
    if (signal?.aborted) {
      const abortErr = new Error('Request aborted by caller signal');
      abortErr.name = 'AbortError';
      abortErr.callerAborted = true;
      throw abortErr;
    }

    // Honor per-origin adaptive 429/503 pause window before sending
    if (breaker && origin) {
      const pauseMs = breaker.getPauseRemainingMs(origin);
      const remaining = effectiveBudgetMs - (Date.now() - startedAt);
      if (pauseMs > 0 && remaining > pauseMs + 25) {
        await sleepFn(Math.min(pauseMs, maxDelayMs), signal);
      }
    }

    const elapsed = Date.now() - startedAt;
    const remainingBudget = effectiveBudgetMs - elapsed;
    const attemptTimeout = Math.max(10, Math.min(timeoutMs, remainingBudget > 0 ? remainingBudget : timeoutMs));

    const controller = new AbortController();
    let timedOutThisAttempt = false;
    const onParentAbort = () => controller.abort(signal.reason);
    if (signal) {
      if (signal.aborted) controller.abort(signal.reason);
      else signal.addEventListener('abort', onParentAbort, { once: true });
    }
    const timer = setTimeout(() => {
      timedOutThisAttempt = true;
      controller.abort();
    }, attemptTimeout);

    try {
      const resp = await fetchImpl(url, { ...init, signal: controller.signal });
      clearTimeout(timer);
      signal?.removeEventListener?.('abort', onParentAbort);

      if (resp.ok) {
        if (breaker && origin) {
          breakerNotified = true;
          breaker.recordSuccess(origin);
        }
        return resp;
      }

      const cls = classifyHttpFailure({ status: resp.status });
      lastResponse = resp;

      if (!cls.retryable) {
        // Client/auth/quarantine 4xx: origin IS alive and reachable; fail fast with 0 retries.
        if (breaker && origin) {
          breakerNotified = true;
          breaker.recordSuccess(origin);
        }
        return resp;
      }

      const retryAfterMs = parseRetryAfterMs(resp.headers?.get?.('retry-after'), { maxDelayMs });
      const delayMs = computeJitterBackoffMs(attempt, { baseDelayMs, maxDelayMs, retryAfterMs, randomFn });
      if (breaker && origin && (resp.status === 429 || resp.status === 503)) {
        breaker.pauseOrigin(origin, delayMs);
      }

      const budgetLeft = effectiveBudgetMs - (Date.now() - startedAt);
      if (attempt < attemptsCap && budgetLeft > delayMs + 20) {
        if (typeof onRetry === 'function') {
          onRetry({ url, origin, attempt, maxAttempts: attemptsCap, delayMs, status: resp.status, reason: cls.reason });
        }
        await sleepFn(delayMs, signal);
        continue;
      }

      // Final attempt exhausted on transient 5xx/429/408
      if (breaker && origin) {
        breakerNotified = true;
        breaker.recordFailure(origin, { hard: false, retryAfterMs: retryAfterMs || 0, reason: cls.reason });
      }
      return resp;
    } catch (err) {
      clearTimeout(timer);
      signal?.removeEventListener?.('abort', onParentAbort);
      lastError = err;

      if (signal?.aborted) {
        err.callerAborted = true;
        throw err;
      }

      const cls = classifyHttpFailure({ error: err });
      if (cls.hardUnreachable) {
        if (breaker && origin) {
          breakerNotified = true;
          breaker.recordFailure(origin, { hard: true, reason: cls.reason });
        }
        throw err;
      }

      if (timedOutThisAttempt || cls.isTimeout) {
        const delayMs = computeJitterBackoffMs(attempt, { baseDelayMs, maxDelayMs, randomFn });
        const budgetLeft = effectiveBudgetMs - (Date.now() - startedAt);
        if (retryOnTimeout && attempt < attemptsCap && budgetLeft > delayMs + 30) {
          if (typeof onRetry === 'function') {
            onRetry({ url, origin, attempt, maxAttempts: attemptsCap, delayMs, reason: 'timeout' });
          }
          await sleepFn(delayMs, signal);
          continue;
        }
        if (breaker && origin) {
          breakerNotified = true;
          breaker.recordFailure(origin, { hard: Boolean(tripBreakerOnTimeout), reason: 'timeout' });
        }
        throw err;
      }

      if (cls.retryable) {
        const delayMs = computeJitterBackoffMs(attempt, { baseDelayMs, maxDelayMs, randomFn });
        const budgetLeft = effectiveBudgetMs - (Date.now() - startedAt);
        if (attempt < attemptsCap && budgetLeft > delayMs + 20) {
          if (typeof onRetry === 'function') {
            onRetry({ url, origin, attempt, maxAttempts: attemptsCap, delayMs, reason: cls.reason });
          }
          await sleepFn(delayMs, signal);
          continue;
        }
        if (breaker && origin) {
          breakerNotified = true;
          breaker.recordFailure(origin, { hard: false, reason: cls.reason });
        }
        throw err;
      }

      throw err;
    }
  }

  if (lastResponse) return lastResponse;
  throw lastError || new Error(`Request failed for ${url}`);
  } finally {
    // Prevent halfOpenInFlight slot leak if caller aborted mid-probe without settling breaker
    if (reservedHalfOpenProbe && !breakerNotified && breaker && origin) {
      const st = breaker.origins?.get?.(origin) || breaker._states?.get?.(origin);
      if (st && st.halfOpenInFlight > 0) st.halfOpenInFlight -= 1;
    }
  }
}

/**
 * Checks whether a non-zero subprocess result looks like a transient infrastructure error
 * (network reset, Nexus 503/504/429, git RPC failed) rather than a deterministic compile/test/quarantine failure.
 */
export function isTransientSubprocessResult(res, { retryOnTimeout = false } = {}) {
  if (!res || res.status === 0 || res.aborted) return false;
  if (res.timedOut) return Boolean(retryOnTimeout);
  const tailOut = String(res.stdout || '').slice(-16384);
  const tailErr = String(res.stderr || '').slice(-16384);
  const combined = `${tailErr} ${tailOut} ${res.error?.message || ''}`;
  if (DETERMINISTIC_BUILD_ERROR_RE.test(combined) && !TRANSIENT_SUBPROCESS_RE.test(combined)) {
    return false;
  }
  return TRANSIENT_SUBPROCESS_RE.test(combined);
}

/**
 * Executes a subprocess via `spawnAsync` with transient-only retries (never retries deterministic
 * compilation, unit test, or 403 Nexus quarantine errors).
 */
export async function spawnAsyncWithRetry(
  command,
  args = [],
  {
    maxRetries = 2,
    baseDelayMs = 400,
    maxDelayMs = 4000,
    retryOnTimeout = false,
    signal = null,
    sleepFn = defaultSleep,
    randomFn = Math.random,
    onRetry = null,
    spawnImpl = spawnAsync,
    ...spawnOpts
  } = {}
) {
  const attempts = Math.max(1, (Number(maxRetries) || 0) + 1);
  let lastRes = null;

  for (let attempt = 1; attempt <= attempts; attempt++) {
    const res = await spawnImpl(command, args, { ...spawnOpts, signal });
    lastRes = { ...res, attempts: attempt };
    if (res.status === 0 || res.aborted || signal?.aborted) {
      return lastRes;
    }
    if (attempt < attempts && isTransientSubprocessResult(res, { retryOnTimeout })) {
      const delayMs = computeJitterBackoffMs(attempt, { baseDelayMs, maxDelayMs, randomFn });
      if (typeof onRetry === 'function') {
        onRetry({ command, args, attempt, maxAttempts: attempts, delayMs, status: res.status });
      }
      await sleepFn(delayMs, signal);
      continue;
    }
    return lastRes;
  }
  return lastRes;
}

/**
 * Bounded-concurrency async mapper preserving input ordering.
 */
export async function mapWithConcurrency(items = [], concurrency = 16, mapperFn) {
  const list = Array.isArray(items) ? items : [];
  if (list.length === 0) return [];
  const limit = Math.max(1, Math.min(list.length, Number(concurrency) || 16));
  const results = new Array(list.length);
  let cursor = 0;

  async function worker() {
    while (cursor < list.length) {
      const idx = cursor++;
      results[idx] = await mapperFn(list[idx], idx);
    }
  }

  await Promise.all(Array.from({ length: limit }, () => worker()));
  return results;
}

/**
 * Bounded async background task pool (used for non-blocking workspace cleanup & async Lane 5 side-tasks
 * so heavy CPU build slots are NEVER stalled waiting on Windows `rm -rf` of `node_modules`/`target`).
 * Call `await pool.drain()` before exiting to guarantee all background tasks complete cleanly.
 */
export function createBackgroundPool(maxConcurrent = 8) {
  let limit = Math.max(1, Number(maxConcurrent) || 8);
  const queue = [];
  const inFlight = new Set();
  let submitted = 0;
  let completed = 0;
  let failed = 0;
  let concurrencyAdjustments = 0;

  const pump = () => {
    while (inFlight.size < limit && queue.length > 0) {
      const { fn, resolve } = queue.shift();
      const p = Promise.resolve()
        .then(() => fn())
        .then((val) => {
          completed += 1;
          return val;
        })
        .catch(() => {
          failed += 1;
          return false;
        })
        .finally(() => {
          inFlight.delete(p);
          resolve();
          pump();
        });
      inFlight.add(p);
    }
  };

  return {
    setConcurrency(nextLimit) {
      const n = Number(nextLimit);
      if (!Number.isFinite(n)) return limit;
      const clamped = Math.max(1, Math.min(32, Math.floor(n)));
      if (clamped !== limit) {
        limit = clamped;
        concurrencyAdjustments += 1;
        pump();
      }
      return limit;
    },
    getConcurrency() {
      return limit;
    },
    submit(fn) {
      submitted += 1;
      return new Promise((resolve) => {
        queue.push({ fn, resolve });
        pump();
      });
    },
    async drain() {
      while (queue.length > 0 || inFlight.size > 0) {
        if (inFlight.size > 0) {
          await Promise.allSettled(Array.from(inFlight));
        } else {
          pump();
        }
      }
    },
    getStats() {
      return {
        limit,
        submitted,
        completed,
        failed,
        active: inFlight.size,
        queued: queue.length,
        concurrencyAdjustments
      };
    }
  };
}

// ============================================================================
// Intelligent Dynamically Adjusted Failure-Pattern Retry Engine & Retry Budget
// ============================================================================

export const FAILURE_PATTERNS = Object.freeze({
  LOCK_CONTENTION: 'LOCK_CONTENTION',
  TRANSIENT_SOCKET_RESET: 'TRANSIENT_SOCKET_RESET',
  RATE_LIMITED_429: 'RATE_LIMITED_429',
  UPSTREAM_5XX_BURST: 'UPSTREAM_5XX_BURST',
  RESOURCE_PRESSURE_OOM: 'RESOURCE_PRESSURE_OOM',
  APP_TIMEOUT_HANG: 'APP_TIMEOUT_HANG',
  POISON_PILL_DETERMINISTIC: 'POISON_PILL_DETERMINISTIC',
  HEALTHY: 'HEALTHY'
});

const LOCK_CONTENTION_RE = /\b(?:SQLITE_BUSY|SQLITE_LOCKED|EBUSY|ELOCKED|index\.lock|cannot lock ref|maven-lock|lock file|database is locked|resource temporarily unavailable)\b/i;
const OOM_PRESSURE_RE = /\b(?:ENOMEM|OutOfMemoryError|Java heap space|GC overhead limit|Allocation failed|heap out of memory|Cannot allocate memory|exit(?: code)?[=:\s]+137|killed by signal SIGKILL)\b/i;
const RATE_LIMIT_RE = /\b(?:429|Too Many Requests|rate[\s_-]*limit(?:ed|ing)?|throttl(?:ed|ing)|Retry-After)\b/i;
const UPSTREAM_5XX_RE = /\b(?:502|503|504|Bad Gateway|Service Unavailable|Gateway Timeout|upstream connect error)\b/i;
const SOCKET_RESET_RE = /\b(?:ECONNRESET|EPIPE|ETIMEDOUT|EAI_AGAIN|socket hang up|connection reset|broken pipe|TLS handshake timeout|network timeout|fetch failed)\b/i;
const POISON_PILL_RE = /\b(?:401|403|404|Unauthorized|Forbidden|quarantin(?:e|ed)|Repository not found|Authentication failed|COMPILATION ERROR|SyntaxError|ParseError|GR-00[1-9]|Cannot find module|NoClassDefFoundError)\b/i;

function extractInlineRetryAfterMs(text) {
  const m = String(text || '').match(/retry[-_\s]?after\s*[:=]\s*(\d+(?:\.\d+)?)\s*(ms|s|sec|seconds?)?/i);
  if (!m) return 0;
  const val = Number(m[1]);
  if (!Number.isFinite(val) || val <= 0) return 0;
  const unit = String(m[2] || 's').toLowerCase();
  return unit === 'ms' ? Math.round(val) : Math.round(val * 1000);
}

/**
 * Fine-grained failure-pattern classifier that drives dynamic backoff, concurrency adaptation,
 * deadline extension, fast-fail poison-pill isolation, and immediate agent wake-up decisions.
 */
export function classifyFailurePattern({
  status = null,
  buildStatus = null,
  error = null,
  buildDetail = null,
  stderr = null,
  stdout = null,
  timedOut = false,
  failureCategory = null,
  retryAfterMs = 0
} = {}) {
  const combined = [error, buildDetail, stderr, stdout].filter(Boolean).join(' ').trim();
  const baseCls = classifyFailureKind({ status, buildStatus, error, buildDetail, stderr, stdout, timedOut, failureCategory });
  const hasExplicitFailureSignal =
    Boolean(error) ||
    Boolean(timedOut) ||
    baseCls.category !== 'HEALTHY' ||
    LOCK_CONTENTION_RE.test(combined) ||
    OOM_PRESSURE_RE.test(combined) ||
    RATE_LIMIT_RE.test(combined) ||
    UPSTREAM_5XX_RE.test(combined) ||
    SOCKET_RESET_RE.test(combined) ||
    POISON_PILL_RE.test(combined);
  if (!hasExplicitFailureSignal) {
    return {
      pattern: FAILURE_PATTERNS.HEALTHY,
      category: 'HEALTHY',
      retryable: false,
      maxRetries: 0,
      baseDelayMs: 0,
      maxDelayMs: 0,
      deadlineMultiplier: 1,
      concurrencyAction: 'KEEP',
      preferLowConcurrency: false,
      routeToDlqImmediately: false,
      notifyAgentImmediately: false,
      retryAfterMs: 0,
      suggestedAction: 'None',
      reason: 'ok'
    };
  }

  // 1. Lock contention (SQLite WAL busy, git index.lock, maven file lock): ultra-short jitter, zero concurrency penalty
  if (LOCK_CONTENTION_RE.test(combined)) {
    return {
      pattern: FAILURE_PATTERNS.LOCK_CONTENTION,
      category: 'INFRA_PRESSURE',
      retryable: true,
      maxRetries: 4,
      baseDelayMs: 120,
      maxDelayMs: 600,
      deadlineMultiplier: 1,
      concurrencyAction: 'KEEP',
      preferLowConcurrency: false,
      routeToDlqImmediately: false,
      notifyAgentImmediately: false,
      retryAfterMs: 0,
      suggestedAction: 'Re-try immediately after short randomized jitter; inspect lock holder only if exhausted.',
      reason: combined.slice(0, 180)
    };
  }

  // 2. Memory / OOM pressure: halve concurrency immediately and re-run with low-concurrency slot preference
  if (OOM_PRESSURE_RE.test(combined)) {
    return {
      pattern: FAILURE_PATTERNS.RESOURCE_PRESSURE_OOM,
      category: 'INFRA_PRESSURE',
      retryable: true,
      maxRetries: 2,
      baseDelayMs: 1200,
      maxDelayMs: 4000,
      deadlineMultiplier: 1.25,
      concurrencyAction: 'HALVE',
      preferLowConcurrency: true,
      routeToDlqImmediately: false,
      notifyAgentImmediately: false,
      retryAfterMs: 0,
      suggestedAction: 'Reduce active build concurrency or raise container RAM/MAVEN_OPTS heap before redriving.',
      reason: combined.slice(0, 180)
    };
  }

  // 3. Rate-limited (HTTP 429 / Retry-After): honor Retry-After and smoothly trim concurrency
  if (RATE_LIMIT_RE.test(combined) || retryAfterMs > 0) {
    const effectiveRetryAfter = Math.max(Number(retryAfterMs) || 0, extractInlineRetryAfterMs(combined));
    return {
      pattern: FAILURE_PATTERNS.RATE_LIMITED_429,
      category: 'INFRA_PRESSURE',
      retryable: true,
      maxRetries: 3,
      baseDelayMs: Math.max(1500, effectiveRetryAfter),
      maxDelayMs: Math.max(15000, effectiveRetryAfter),
      deadlineMultiplier: 1,
      concurrencyAction: 'TRIM',
      preferLowConcurrency: false,
      routeToDlqImmediately: false,
      notifyAgentImmediately: false,
      retryAfterMs: effectiveRetryAfter,
      suggestedAction: 'Pause origin briefly per Retry-After header and lower --iq-concurrency if 429 persists.',
      reason: combined.slice(0, 180)
    };
  }

  // 4. Upstream 502/503/504 burst: decorrelated jitter scaled by sliding-window burst density + circuit breaker
  if (UPSTREAM_5XX_RE.test(combined)) {
    return {
      pattern: FAILURE_PATTERNS.UPSTREAM_5XX_BURST,
      category: 'INFRA_PRESSURE',
      retryable: true,
      maxRetries: 3,
      baseDelayMs: 800,
      maxDelayMs: 8000,
      deadlineMultiplier: 1,
      concurrencyAction: 'TRIM',
      preferLowConcurrency: false,
      routeToDlqImmediately: false,
      notifyAgentImmediately: false,
      retryAfterMs: 0,
      suggestedAction: 'Check internal Sonatype IQ / Nexus health; redrive DLQ items once upstream 5xx clears.',
      reason: combined.slice(0, 180)
    };
  }

  // 5. Transient socket / network reset: fast jitter retry to minimize idle time
  if (SOCKET_RESET_RE.test(combined) || status === 'INFRA_ERROR_RETRYABLE' || buildStatus === 'INFRA_ERROR_RETRYABLE') {
    return {
      pattern: FAILURE_PATTERNS.TRANSIENT_SOCKET_RESET,
      category: 'INFRA_PRESSURE',
      retryable: true,
      maxRetries: 3,
      baseDelayMs: 250,
      maxDelayMs: 2500,
      deadlineMultiplier: 1,
      concurrencyAction: 'KEEP',
      preferLowConcurrency: false,
      routeToDlqImmediately: false,
      notifyAgentImmediately: false,
      retryAfterMs: 0,
      suggestedAction: 'Retry swiftly on transient proxy/socket reset; check corporate proxy keep-alive if persistent.',
      reason: combined.slice(0, 180)
    };
  }

  // 6. Isolated per-app timeout hang: retry once swiftly with extended 1.5x deadline, zero global concurrency penalty
  if (timedOut || status === 'TIMED_OUT_RETRYABLE' || buildStatus === 'TIMED_OUT_RETRYABLE' || /\bAPP_TIMEOUT\b|timed? ?out/i.test(combined)) {
    return {
      pattern: FAILURE_PATTERNS.APP_TIMEOUT_HANG,
      category: 'INFRA_PRESSURE',
      retryable: true,
      maxRetries: 1,
      baseDelayMs: 500,
      maxDelayMs: 1500,
      deadlineMultiplier: 1.5,
      concurrencyAction: 'KEEP',
      preferLowConcurrency: false,
      routeToDlqImmediately: false,
      notifyAgentImmediately: false,
      retryAfterMs: 0,
      suggestedAction: 'Inspect slow/hung test or increase --app-timeout-ms if build legitimately exceeds deadline.',
      reason: combined.slice(0, 180) || 'App execution exceeded wall-clock timeout'
    };
  }

  // 7. Poison pill / deterministic failure (401/403 quarantine, compile error, 404): 0 retries, immediate DLQ + agent wake-up!
  const isQuarantine = buildStatus === 'BUILD_BLOCKED_QUARANTINE' || /quarantin/i.test(combined);
  return {
    pattern: FAILURE_PATTERNS.POISON_PILL_DETERMINISTIC,
    category: 'APP_DETERMINISTIC',
    retryable: false,
    maxRetries: 0,
    baseDelayMs: 0,
    maxDelayMs: 0,
    deadlineMultiplier: 1,
    concurrencyAction: 'KEEP',
    preferLowConcurrency: false,
    routeToDlqImmediately: true,
    notifyAgentImmediately: true,
    retryAfterMs: 0,
    suggestedAction: isQuarantine
      ? 'Inspect Nexus Firewall quarantine report; apply safe unquarantined version or request AppSec waiver, then redrive.'
      : POISON_PILL_RE.test(combined)
        ? 'Deterministic auth/404/compile/test failure: fix repository/credentials/code and redrive from DLQ.'
        : 'Review build log and HUMAN_REVIEW_REPORT.md, apply targeted fix, and redrive from DLQ.',
    reason: combined.slice(0, 180) || String(buildStatus || status || 'deterministic failure')
  };
}

/**
 * Sliding-window Retry Budget (Google SRE / Envoy pattern):
 * Caps retries to `maxRetryRatio` of recent traffic (with a `minRetriesPerWindow` floor so small runs
 * still recover) — preventing retry storms from starving healthy applications during outages.
 */
export class RetryBudget {
  constructor({
    windowMs = 60_000,
    maxRetryRatio = 0.25,
    minRetriesPerWindow = 5,
    nowFn = () => Date.now()
  } = {}) {
    this.windowMs = Math.max(1000, Number(windowMs) || 60_000);
    this.maxRetryRatio = Math.min(1, Math.max(0.05, Number(maxRetryRatio) || 0.25));
    this.minRetriesPerWindow = Math.max(1, Number(minRetriesPerWindow) || 5);
    this.nowFn = nowFn;
    this.requestTimestamps = [];
    this.retryTimestamps = [];
    this.totalDenied = 0;
  }

  _prune(now) {
    const cutoff = now - this.windowMs;
    while (this.requestTimestamps.length > 0 && this.requestTimestamps[0] < cutoff) {
      this.requestTimestamps.shift();
    }
    while (this.retryTimestamps.length > 0 && this.retryTimestamps[0] < cutoff) {
      this.retryTimestamps.shift();
    }
  }

  recordRequest() {
    const now = this.nowFn();
    this._prune(now);
    this.requestTimestamps.push(now);
  }

  canConsumeRetry() {
    const now = this.nowFn();
    this._prune(now);
    const reqs = Math.max(1, this.requestTimestamps.length);
    const retries = this.retryTimestamps.length;
    const allowedLimit = Math.max(this.minRetriesPerWindow, Math.ceil(reqs * this.maxRetryRatio));
    return {
      allowed: retries < allowedLimit,
      retriesInWindow: retries,
      requestsInWindow: this.requestTimestamps.length,
      allowedLimit,
      ratio: Number((retries / reqs).toFixed(3))
    };
  }

  consumeRetry() {
    const check = this.canConsumeRetry();
    if (!check.allowed) {
      this.totalDenied += 1;
      return check;
    }
    this.retryTimestamps.push(this.nowFn());
    return { ...check, retriesInWindow: this.retryTimestamps.length };
  }

  getSummary() {
    const state = this.canConsumeRetry();
    return {
      ...state,
      maxRetryRatio: this.maxRetryRatio,
      minRetriesPerWindow: this.minRetriesPerWindow,
      totalDenied: this.totalDenied
    };
  }
}

/**
 * Failure-pattern-driven Adaptive Retry Strategist:
 * Dynamically tunes retry counts, decorrelated jitter delays, deadline extensions,
 * concurrency hints, and Dead Letter Queue (DLQ) routing based on real-time failure patterns
 * and sliding-window burst density.
 */
export class AdaptiveRetryStrategist {
  constructor({
    maxAppRetries = 2,
    retryBackoffScale = 1,
    budget = null,
    nowFn = () => Date.now(),
    randomFn = Math.random
  } = {}) {
    this.maxAppRetriesCap = Math.max(0, Number(maxAppRetries) || 0);
    this.retryBackoffScale = Math.max(0.01, Number(retryBackoffScale) || 1);
    this.budget = budget || new RetryBudget({ nowFn });
    this.nowFn = nowFn;
    this.randomFn = randomFn;
    this.recentByPattern = new Map();
    this.patternCounts = {};
    this.dlqRoutedCount = 0;
    this.retriesPlannedCount = 0;
    this.budgetExhaustedCount = 0;
  }

  recordAttemptStart() {
    this.budget.recordRequest();
  }

  _recordPatternHit(pattern) {
    const now = this.nowFn();
    this.patternCounts[pattern] = (this.patternCounts[pattern] || 0) + 1;
    let arr = this.recentByPattern.get(pattern);
    if (!arr) {
      arr = [];
      this.recentByPattern.set(pattern, arr);
    }
    arr.push(now);
    const cutoff = now - 60_000;
    while (arr.length > 0 && arr[0] < cutoff) arr.shift();
    return arr.length;
  }

  planRetry({
    appName = 'app',
    failure = {},
    priorAttempts = 0,
    baseTimeoutMs = 0
  } = {}) {
    const cls = classifyFailurePattern(failure);
    if (cls.pattern === FAILURE_PATTERNS.HEALTHY) {
      return {
        ...cls,
        shouldRetry: false,
        routeToDlq: false,
        notifyAgentImmediately: false,
        delayMs: 0,
        nextTimeoutMs: baseTimeoutMs,
        attemptNumber: priorAttempts
      };
    }

    const recentHits = this._recordPatternHit(cls.pattern);

    // Poison pills fail fast in 0ms -> straight to DLQ + immediate agent wake-up!
    if (!cls.retryable || cls.routeToDlqImmediately) {
      this.dlqRoutedCount += 1;
      return {
        ...cls,
        shouldRetry: false,
        routeToDlq: true,
        notifyAgentImmediately: true,
        delayMs: 0,
        nextTimeoutMs: baseTimeoutMs,
        recentPatternHits: recentHits,
        attemptNumber: priorAttempts + 1,
        decisionReason: `Poison-pill/deterministic failure (${cls.pattern}); fast-failing directly to DLQ with 0 retries.`
      };
    }

    // Effective max retries for this pattern: lock contention allows up to pattern max if cap > 0
    const effectiveMaxRetries =
      this.maxAppRetriesCap === 0
        ? 0
        : cls.pattern === FAILURE_PATTERNS.LOCK_CONTENTION
          ? Math.max(this.maxAppRetriesCap, cls.maxRetries)
          : Math.min(this.maxAppRetriesCap, cls.maxRetries);

    if (priorAttempts >= effectiveMaxRetries) {
      this.dlqRoutedCount += 1;
      return {
        ...cls,
        shouldRetry: false,
        routeToDlq: true,
        notifyAgentImmediately: true,
        delayMs: 0,
        nextTimeoutMs: baseTimeoutMs,
        recentPatternHits: recentHits,
        attemptNumber: priorAttempts + 1,
        decisionReason: `Exhausted ${effectiveMaxRetries} adaptive retry attempt(s) for ${cls.pattern}; routing ${appName} to DLQ & waking agent immediately.`
      };
    }

    // Consult sliding-window Retry Budget to prevent cascading retry storms
    const budgetRes = this.budget.consumeRetry();
    if (!budgetRes.allowed) {
      this.budgetExhaustedCount += 1;
      this.dlqRoutedCount += 1;
      return {
        ...cls,
        shouldRetry: false,
        budgetExhausted: true,
        routeToDlq: true,
        notifyAgentImmediately: true,
        delayMs: 0,
        nextTimeoutMs: baseTimeoutMs,
        recentPatternHits: recentHits,
        attemptNumber: priorAttempts + 1,
        decisionReason: `Retry budget exhausted (${budgetRes.retriesInWindow}/${budgetRes.allowedLimit} retries in window); isolating ${appName} to DLQ to protect healthy apps.`
      };
    }

    // Dynamic burst-aware decorrelated jitter backoff
    const nextAttempt = priorAttempts + 1;
    const burstMultiplier =
      cls.pattern === FAILURE_PATTERNS.UPSTREAM_5XX_BURST || cls.pattern === FAILURE_PATTERNS.RATE_LIMITED_429
        ? recentHits >= 4
          ? 2.0
          : recentHits >= 2
            ? 1.4
            : 1.0
        : 1.0;

    let rawDelay;
    if (cls.retryAfterMs > 0) {
      rawDelay = cls.retryAfterMs + Math.round(this.randomFn() * 250);
    } else {
      const expBase = cls.baseDelayMs * Math.pow(2, nextAttempt - 1) * burstMultiplier;
      const capped = Math.min(cls.maxDelayMs, expBase);
      // Decorrelated jitter between 50% and 100% of capped delay (keeps retries fast & desynchronized)
      rawDelay = Math.round(capped * (0.5 + 0.5 * this.randomFn()));
    }
    const delayMs = Math.max(10, Math.round(rawDelay * this.retryBackoffScale));
    const nextTimeoutMs =
      baseTimeoutMs > 0 && cls.deadlineMultiplier > 1
        ? Math.round(baseTimeoutMs * cls.deadlineMultiplier)
        : baseTimeoutMs;

    this.retriesPlannedCount += 1;
    return {
      ...cls,
      shouldRetry: true,
      budgetExhausted: false,
      routeToDlq: false,
      notifyAgentImmediately: false,
      delayMs,
      nextTimeoutMs,
      recentPatternHits: recentHits,
      attemptNumber: nextAttempt,
      effectiveMaxRetries,
      decisionReason: `Adaptive retry #${nextAttempt}/${effectiveMaxRetries} for ${cls.pattern} in ${delayMs}ms (burstHits=${recentHits}, concurrency=${cls.concurrencyAction}${nextTimeoutMs > baseTimeoutMs ? `, extendedTimeout=${nextTimeoutMs}ms` : ''}).`
    };
  }

  getSummary() {
    return {
      patternCounts: { ...this.patternCounts },
      retriesPlannedCount: this.retriesPlannedCount,
      dlqRoutedCount: this.dlqRoutedCount,
      budgetExhaustedCount: this.budgetExhaustedCount,
      retryBudget: this.budget.getSummary()
    };
  }
}
