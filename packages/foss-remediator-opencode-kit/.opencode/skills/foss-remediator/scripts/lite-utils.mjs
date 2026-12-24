/**
 * Shared pure-Node.js helpers for the FOSS Remediator OpenCode CLI helpers.
 * Zero external dependencies, cross-platform (Windows/macOS/Linux).
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';

export const SECRET_PATH_RE =
  /(?:^|\/)(?:\.env(?:\.[^/]+)?|id_rsa|id_ed25519|.*(?:secret|credential|keystore|truststore|private[_-]?key).*)\b|\.(?:p12|pfx|jks|pem|key|kdbx)$/i;

export const LOCKFILE_RE =
  /(?:^|\/)(?:package-lock\.json|pnpm-lock\.yaml|yarn\.lock|poetry\.lock|Pipfile\.lock|go\.sum|Cargo\.lock|Gemfile\.lock|composer\.lock|packages\.lock\.json)$/i;

export const TEST_PATH_RE =
  /(?:^|\/)(?:src\/test\/|tests?\/|__tests__\/|spec\/)|(?:\.(?:test|spec)\.[^./]+|Test\.java|Tests\.cs|_test\.go|_test\.py|test_[^/]+\.py)$/i;

export const SKIP_DIRS = new Set([
  '.git',
  'node_modules',
  'target',
  'build',
  'dist',
  'out',
  '.venv',
  'venv',
  '__pycache__',
  'vendor',
  '.foss-remediator',
  '.idea',
  '.vscode'
]);

const SENSITIVE_ENV_KEY_RE =
  /(?:^|_)(?:SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|APIKEY|PRIVATE_KEY|ACCESS_KEY|AUTH_HEADER|BEARER|CREDENTIAL)(?:$|_)|^(?:SONATYPE_IQ_|CONFLUENCE_|JIRA_|GITHUB_TOKEN|GH_TOKEN|GITLAB_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY|GEMINI_API_KEY|AWS_SECRET|AZURE_CLIENT_SECRET|NPM_TOKEN)/i;

const EOL_PRODUCT_MAP = [
  { re: /^org\.springframework\.boot:spring-boot/i, product: 'spring-boot' },
  { re: /^org\.springframework:spring-/i, product: 'spring-framework' },
  { re: /^org\.apache\.tomcat/i, product: 'tomcat' },
  { re: /^ch\.qos\.logback:/i, product: 'logback' },
  { re: /^org\.apache\.logging\.log4j:/i, product: 'log4j' },
  { re: /^org\.hibernate/i, product: 'hibernate' },
  { re: /^com\.fasterxml\.jackson/i, product: 'jackson' },
  { re: /^django$/i, product: 'django' },
  { re: /^flask$/i, product: 'flask' },
  { re: /^fastapi$/i, product: 'fastapi' },
  { re: /^react(?:-dom)?$/i, product: 'react' },
  { re: /^next$/i, product: 'nextjs' },
  { re: /^angular|@angular\/core$/i, product: 'angular' },
  { re: /^vue$/i, product: 'vue' },
  { re: /^express$/i, product: 'nodejs' },
  { re: /^rails$/i, product: 'rails' },
  { re: /^laravel\/framework$/i, product: 'laravel' }
];

export function toPosixRel(rootDir, absPath) {
  return path.relative(rootDir, absPath).replace(/\\/g, '/');
}

export function isSecretPath(relPath) {
  return SECRET_PATH_RE.test(String(relPath || '').replace(/\\/g, '/'));
}

export function isLockfilePath(relPath) {
  return LOCKFILE_RE.test(String(relPath || '').replace(/\\/g, '/'));
}

export function isTestPath(relPath) {
  return TEST_PATH_RE.test(String(relPath || '').replace(/\\/g, '/'));
}

export function sha256File(filePath) {
  const buf = fs.readFileSync(filePath);
  return crypto.createHash('sha256').update(buf).digest('hex');
}

export function parseVersionTuple(v) {
  const clean = String(v || '')
    .trim()
    .replace(/^[v^~>=<\s]+/, '');
  const m = clean.match(/^(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?(?:[-.](.+))?$/);
  if (!m) return null;
  return {
    raw: clean,
    major: Number(m[1]),
    minor: Number(m[2] ?? 0),
    patch: Number(m[3] ?? 0),
    build: Number(m[4] ?? 0),
    qual: m[5] || ''
  };
}

export function compareVersions(a, b) {
  const pa = parseVersionTuple(a);
  const pb = parseVersionTuple(b);
  if (!pa && !pb) return String(a || '').localeCompare(String(b || ''));
  if (!pa) return -1;
  if (!pb) return 1;
  for (const k of ['major', 'minor', 'patch', 'build']) {
    if (pa[k] !== pb[k]) return pa[k] - pb[k];
  }
  if (!pa.qual && pb.qual) {
    if (/^(?:alpha|beta|rc|m\d|snapshot)/i.test(pb.qual)) return 1;
  }
  if (pa.qual && !pb.qual) {
    if (/^(?:alpha|beta|rc|m\d|snapshot)/i.test(pa.qual)) return -1;
  }
  return pa.qual.localeCompare(pb.qual);
}

export function isSameMajor(installed, candidate) {
  const pi = parseVersionTuple(installed);
  const pc = parseVersionTuple(candidate);
  if (!pi || !pc) return false;
  return pi.major === pc.major && compareVersions(candidate, installed) > 0;
}

export function isConcreteVersion(v) {
  if (!v) return false;
  const s = String(v).trim();
  if (!s || /^(?:managed|unknown|unspecified|latest|release)$/i.test(s)) return false;
  if (s.includes('${')) return false;
  return parseVersionTuple(s) !== null;
}

export function parseCliArgs(argv) {
  const positional = [];
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg.startsWith('--')) {
      const eq = arg.indexOf('=');
      if (eq > 2) {
        flags[arg.slice(2, eq)] = arg.slice(eq + 1);
      } else {
        const key = arg.slice(2);
        const next = argv[i + 1];
        if (next !== undefined && !next.startsWith('--')) {
          flags[key] = next;
          i++;
        } else {
          flags[key] = true;
        }
      }
    } else {
      positional.push(arg);
    }
  }
  return { positional, flags };
}

/**
 * Strips sensitive credential/token environment variables before spawning untrusted
 * target repository build/test subprocesses (GR-004 supply-chain hygiene).
 */
export function buildSanitizedEnv(baseEnv = process.env) {
  const out = {};
  for (const [k, v] of Object.entries(baseEnv || {})) {
    if (v === undefined) continue;
    if (SENSITIVE_ENV_KEY_RE.test(k)) continue;
    out[k] = v;
  }
  return out;
}

/**
 * Bounded async concurrency worker pool (zero external dependencies).
 */
export async function mapWithConcurrency(items, concurrency, workerFn) {
  const list = Array.isArray(items) ? items : [];
  if (list.length === 0) return [];
  const cap = Math.max(1, Math.min(list.length, Number(concurrency) || 4));
  const results = new Array(list.length);
  let cursor = 0;
  const runWorker = async () => {
    while (true) {
      const idx = cursor++;
      if (idx >= list.length) break;
      results[idx] = await workerFn(list[idx], idx);
    }
  };
  await Promise.all(Array.from({ length: cap }, runWorker));
  return results;
}

/**
 * Single-flight in-memory promise deduplication cache for concurrent registry/advisory requests.
 */
export function createRequestCache() {
  const map = new Map();
  return {
    getOrFetch(key, fn) {
      if (map.has(key)) return map.get(key);
      const p = Promise.resolve().then(fn).catch((err) => {
        map.delete(key);
        throw err;
      });
      map.set(key, p);
      return p;
    },
    size() {
      return map.size;
    }
  };
}

export function runProcess(cmd, args, { cwd = process.cwd(), timeoutMs = 120_000, env = process.env } = {}) {
  const res = spawnSync(cmd, args, {
    cwd,
    env,
    timeout: timeoutMs,
    encoding: 'utf8',
    maxBuffer: 32 * 1024 * 1024,
    windowsHide: true
  });
  return {
    status: typeof res.status === 'number' ? res.status : 1,
    stdout: res.stdout || '',
    stderr: res.stderr || '',
    error: res.error ? String(res.error.message || res.error) : null,
    timedOut: Boolean(res.error && res.error.code === 'ETIMEDOUT')
  };
}

function killProcessTree(pid, child = null) {
  try {
    child?.stdin?.destroy();
    child?.stdout?.destroy();
    child?.stderr?.destroy();
  } catch {
    // ignore stream destroy errors
  }
  if (pid && pid > 0) {
    try {
      if (process.platform === 'win32') {
        spawnSync('taskkill', ['/pid', String(pid), '/T', '/F'], { stdio: 'ignore', windowsHide: true, timeout: 5000 });
      } else {
        try {
          process.kill(-pid, 'SIGKILL');
        } catch {
          process.kill(pid, 'SIGKILL');
        }
      }
    } catch {
      // ignore already-exited or restricted processes
    }
  }
  try {
    child?.kill('SIGKILL');
  } catch {
    // ignore already-exited
  }
}

const WIN_DIRECT_EXES = new Set(['node', 'node.exe', 'git', 'git.exe', 'go', 'go.exe', 'dotnet', 'dotnet.exe', 'cargo', 'cargo.exe', 'python', 'python.exe', 'python3', 'python3.exe', 'java', 'java.exe']);

function splitSimpleCommand(cmdStr) {
  const s = String(cmdStr || '').trim();
  if (!s) return null;
  const tokens = [];
  let cur = '';
  let quote = null;
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (quote) {
      if (ch === '\\' && quote === '"' && i + 1 < s.length && (s[i + 1] === '"' || s[i + 1] === '\\')) {
        cur += s[++i];
      } else if (ch === quote) {
        quote = null;
      } else {
        cur += ch;
      }
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (/\s/.test(ch)) {
      if (cur.length > 0) {
        tokens.push(cur);
        cur = '';
      }
    } else if (/[|&;<>`$*?( )~]/.test(ch)) {
      return null; // contains unquoted shell operator -> must use shell
    } else {
      cur += ch;
    }
  }
  if (quote) return null;
  if (cur.length > 0) tokens.push(cur);
  if (tokens.length === 0) return null;
  if (process.platform === 'win32') {
    const base = path.basename(tokens[0]).toLowerCase();
    if (!WIN_DIRECT_EXES.has(base)) return null;
  }
  return { bin: tokens[0], args: tokens.slice(1) };
}

/**
 * Streaming async subprocess runner with:
 *   - sanitized environment (GR-004)
 *   - activity-aware rolling idle deadline (`idleTimeoutMs`) + hard cap (`maxTimeoutMs`)
 *   - instant (< 2s) streaming early-abort when `abortOnPattern` matches (e.g., Nexus 403 / 401)
 */
export function runProcessStreaming(
  cmd,
  args = [],
  {
    cwd = process.cwd(),
    env = null,
    sanitizeEnv = true,
    shell = false,
    idleTimeoutMs = 600_000,
    maxTimeoutMs = 2_700_000,
    abortOnPattern = null
  } = {}
) {
  return new Promise((resolve) => {
    const startedAt = Date.now();
    const effectiveEnv = env || (sanitizeEnv ? buildSanitizedEnv(process.env) : process.env);
    let spawnBin = cmd;
    let spawnArgs = args;
    let spawnShell = shell;
    if (shell && (!args || args.length === 0)) {
      const direct = splitSimpleCommand(cmd);
      if (direct) {
        spawnBin = direct.bin;
        spawnArgs = direct.args;
        spawnShell = false;
      }
    }
    const child = spawn(spawnBin, spawnArgs, {
      cwd,
      env: effectiveEnv,
      shell: spawnShell,
      windowsHide: true,
      detached: process.platform !== 'win32'
    });

    let stdout = '';
    let stderr = '';
    let settled = false;
    let timedOut = false;
    let timeoutReason = null;
    let abortedEarly = false;
    let abortMatch = null;
    const MAX_CAPTURE = 8 * 1024 * 1024;

    const finish = (code, errMsg = null) => {
      if (settled) return;
      settled = true;
      clearTimeout(idleTimer);
      clearTimeout(hardTimer);
      resolve({
        status: typeof code === 'number' ? code : 1,
        stdout,
        stderr,
        durationMs: Date.now() - startedAt,
        timedOut,
        timeoutReason,
        abortedEarly,
        abortMatch,
        error: errMsg
      });
    };

    const resetIdleTimer = () => {
      clearTimeout(idleTimer);
      idleTimer = setTimeout(() => {
        timedOut = true;
        timeoutReason = `IDLE_TIMEOUT_${Math.round(idleTimeoutMs / 1000)}S`;
        killProcessTree(child.pid, child);
        finish(124, `Subprocess idle timeout after ${idleTimeoutMs}ms`);
      }, Math.max(5_000, Number(idleTimeoutMs) || 600_000));
    };

    let idleTimer = null;
    resetIdleTimer();

    const hardTimer = setTimeout(() => {
      timedOut = true;
      timeoutReason = `MAX_TIMEOUT_${Math.round(maxTimeoutMs / 1000)}S`;
      killProcessTree(child.pid, child);
      finish(124, `Subprocess hard timeout after ${maxTimeoutMs}ms`);
    }, Math.max(10_000, Number(maxTimeoutMs) || 2_700_000));

    const handleChunk = (chunk, isErr) => {
      const text = chunk.toString('utf8');
      resetIdleTimer();
      if (isErr) {
        if (stderr.length < MAX_CAPTURE) stderr += text;
      } else {
        if (stdout.length < MAX_CAPTURE) stdout += text;
      }
      if (!abortedEarly && abortOnPattern && abortOnPattern.test(text)) {
        const m = text.match(abortOnPattern);
        abortedEarly = true;
        abortMatch = m ? m[0] : 'ABORT_PATTERN_MATCHED';
        killProcessTree(child.pid, child);
        finish(1, `Early-aborted on streaming pattern: ${abortMatch}`);
      }
    };

    child.stdout?.on('data', (c) => handleChunk(c, false));
    child.stderr?.on('data', (c) => handleChunk(c, true));
    child.on('error', (err) => finish(1, String(err.message || err)));
    child.on('close', (code) => finish(code ?? 1));
  });
}

/**
 * Reads lightweight repo-local run memory (`.foss-remediator/local-memory.json`) for
 * adaptive build timeouts, verified commands, quarantined coords, and rejected OODA attempts.
 */
export function readLocalRepoMemory(repoDir) {
  const memPath = path.join(path.resolve(repoDir), '.foss-remediator', 'local-memory.json');
  if (!fs.existsSync(memPath)) {
    return {
      schemaVersion: 1,
      buildDurationsMs: [],
      p95BuildDurationMs: 0,
      lastVerifiedBuildCmd: null,
      quarantinedCoords: [],
      rejectedAttempts: [],
      updatedAt: null
    };
  }
  try {
    return JSON.parse(fs.readFileSync(memPath, 'utf8'));
  } catch {
    return {
      schemaVersion: 1,
      buildDurationsMs: [],
      p95BuildDurationMs: 0,
      lastVerifiedBuildCmd: null,
      quarantinedCoords: [],
      rejectedAttempts: [],
      updatedAt: null
    };
  }
}

export function updateLocalRepoMemory(repoDir, update = {}) {
  const absRepo = path.resolve(repoDir);
  const memPath = path.join(absRepo, '.foss-remediator', 'local-memory.json');
  const cur = readLocalRepoMemory(absRepo);
  if (typeof update.buildDurationMs === 'number' && update.buildDurationMs > 0) {
    cur.buildDurationsMs = [...(cur.buildDurationsMs || []), Math.round(update.buildDurationMs)].slice(-20);
    const sorted = [...cur.buildDurationsMs].sort((a, b) => a - b);
    cur.p95BuildDurationMs = sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * 0.95))] || 0;
  }
  if (update.verifiedBuildCmd) cur.lastVerifiedBuildCmd = String(update.verifiedBuildCmd);
  if (update.quarantinedCoord && !cur.quarantinedCoords.includes(update.quarantinedCoord)) {
    cur.quarantinedCoords = [...cur.quarantinedCoords, update.quarantinedCoord].slice(-40);
  }
  if (update.rejectedAttempt) {
    cur.rejectedAttempts = [
      ...(cur.rejectedAttempts || []),
      { ...update.rejectedAttempt, recordedAt: new Date().toISOString() }
    ].slice(-30);
  }
  cur.updatedAt = new Date().toISOString();
  fs.mkdirSync(path.dirname(memPath), { recursive: true });
  fs.writeFileSync(memPath, JSON.stringify(cur, null, 2) + '\n', 'utf8');
  return cur;
}

export function parsePublicationAgeHours(rawDate, nowMs = Date.now()) {
  if (!rawDate) return null;
  const s = String(rawDate).trim();
  // Maven metadata `<lastUpdated>20261224120000</lastUpdated>`
  const mvnTs = s.match(/^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})$/);
  const parsedMs = mvnTs
    ? Date.UTC(Number(mvnTs[1]), Number(mvnTs[2]) - 1, Number(mvnTs[3]), Number(mvnTs[4]), Number(mvnTs[5]), Number(mvnTs[6]))
    : Date.parse(s);
  if (Number.isNaN(parsedMs)) return null;
  return Math.max(0, (nowMs - parsedMs) / 3_600_000);
}

export function isWithinReleaseCooldown(rawDate, cooldownHours = 72, nowMs = Date.now()) {
  const ageHours = parsePublicationAgeHours(rawDate, nowMs);
  if (ageHours == null) return { withinCooldown: false, ageHours: null };
  return {
    withinCooldown: ageHours < Math.max(1, Number(cooldownHours) || 72),
    ageHours: Math.round(ageHours)
  };
}

/**
 * Checks OSS End-of-Life horizon via `endoflife.date` (24h cached in `.foss-remediator/local-cache.json`,
 * gracefully skipped in `--offline` mode or for uncatalogued packages).
 */
export async function checkEolHorizonLite(
  packageKey,
  version,
  { minEolDays = 90, offline = false, cacheDir = null, fetchImpl = globalThis.fetch, nowMs = Date.now(), requestCache = null } = {}
) {
  const hit = EOL_PRODUCT_MAP.find((entry) => entry.re.test(String(packageKey || '')));
  if (!hit || !isConcreteVersion(version)) {
    return { checked: false, safe: true, product: null, eolDate: null, remainingDays: null };
  }
  const cachePath = cacheDir ? path.join(path.resolve(cacheDir), 'local-cache.json') : null;
  let diskCache = {};
  if (cachePath && fs.existsSync(cachePath)) {
    try {
      diskCache = JSON.parse(fs.readFileSync(cachePath, 'utf8'));
    } catch {
      diskCache = {};
    }
  }

  const cacheKey = `eol:${hit.product}`;
  let cycles = null;
  if (diskCache[cacheKey] && nowMs - Number(diskCache[cacheKey].fetchedAtMs || 0) < 86_400_000) {
    cycles = diskCache[cacheKey].cycles;
  } else if (!offline && typeof fetchImpl === 'function') {
    const fetcher = async () => {
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), 5000);
      try {
        const res = await fetchImpl(`https://endoflife.date/api/${encodeURIComponent(hit.product)}.json`, {
          headers: { Accept: 'application/json' },
          signal: ctrl.signal
        });
        if (!res.ok) return null;
        return await res.json();
      } catch {
        return null;
      } finally {
        clearTimeout(timer);
      }
    };
    cycles = requestCache ? await requestCache.getOrFetch(cacheKey, fetcher) : await fetcher();
    if (Array.isArray(cycles) && cachePath) {
      try {
        diskCache[cacheKey] = { fetchedAtMs: nowMs, cycles };
        fs.mkdirSync(path.dirname(cachePath), { recursive: true });
        fs.writeFileSync(cachePath, JSON.stringify(diskCache, null, 2) + '\n', 'utf8');
      } catch {
        // ignore cache write failure
      }
    }
  }

  if (!Array.isArray(cycles)) {
    return { checked: false, safe: true, product: hit.product, eolDate: null, remainingDays: null };
  }

  const vt = parseVersionTuple(version);
  const mm = `${vt.major}.${vt.minor}`;
  const mOnly = `${vt.major}`;
  const cycle = cycles.find((c) => String(c.cycle) === mm) || cycles.find((c) => String(c.cycle) === mOnly) || null;
  if (!cycle || cycle.eol === false || cycle.eol == null) {
    return { checked: true, safe: true, product: hit.product, eolDate: null, remainingDays: null };
  }
  if (cycle.eol === true) {
    return { checked: true, safe: false, product: hit.product, eolDate: 'EXPIRED', remainingDays: 0 };
  }
  const eolMs = Date.parse(String(cycle.eol));
  if (Number.isNaN(eolMs)) {
    return { checked: true, safe: true, product: hit.product, eolDate: String(cycle.eol), remainingDays: null };
  }
  const remainingDays = Math.floor((eolMs - nowMs) / 86_400_000);
  return {
    checked: true,
    safe: remainingDays >= minEolDays,
    product: hit.product,
    eolDate: String(cycle.eol),
    remainingDays
  };
}

export function safeWalkFiles(rootDir, { maxFiles = 4000 } = {}) {
  const out = [];
  const stack = [path.resolve(rootDir)];
  while (stack.length > 0 && out.length < maxFiles) {
    const dir = stack.pop();
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name)) continue;
        stack.push(path.join(dir, entry.name));
      } else if (entry.isFile()) {
        const abs = path.join(dir, entry.name);
        const rel = toPosixRel(rootDir, abs);
        if (isSecretPath(rel)) continue;
        out.push({ abs, rel });
        if (out.length >= maxFiles) break;
      }
    }
  }
  return out.sort((a, b) => a.rel.localeCompare(b.rel));
}

export function slugifyRepo(repoDir) {
  const base = path.basename(path.resolve(repoDir || '.')) || 'repo';
  return base.toLowerCase().replace(/[^a-z0-9._-]+/g, '-').replace(/^-+|-+$/g, '') || 'repo';
}
