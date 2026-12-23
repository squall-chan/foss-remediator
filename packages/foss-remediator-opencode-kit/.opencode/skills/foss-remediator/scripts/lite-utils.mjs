/**
 * Shared pure-Node.js helpers for the FOSS Remediator OpenCode CLI helpers.
 * Zero external dependencies, stateless, cross-platform (Windows/macOS/Linux).
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';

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
    // Release (no qualifier) beats pre-release (alpha/beta/rc/snapshot)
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
        if (isSecretPath(rel)) continue; // GR-004: never read secret/keystore files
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
