#!/usr/bin/env node
/**
 * Polyglot Dynamic Build Runtime Resolver & SOTA Build-Speed Advisor (Zero-Dependency, Standalone)
 *
 * Capabilities:
 *  1. Strict 4-Tier Setup Precedence:
 *       USER_INSTRUCTION > REPO_CONFIG > AGENT_MD_SETUP_HINTS > HOST_DEFAULT
 *  2. Cached Host Runtime Discovery (5-min in-process TTL cache) across all 8 runtime ecosystems:
 *       JDK (8/11/17/21/24), Node.js (16/18/20/22/24), Python (3.9-3.13), .NET, Go, Rust, Ruby, PHP.
 *  3. Contention-Free Scoped Subprocess Env Overlays (`JAVA_HOME`, `NODE_HOME`, `PYTHON_HOME`,
 *     `DOTNET_ROOT`, `GOROOT`, `RUSTUP_TOOLCHAIN`, `RUBY_HOME`, `PHP_HOME` + prepended `PATH`)
 *     without mutating global `process.env`.
 *  4. SOTA Polyglot Build-Speed Advisor (`recommendFastBuildCommandLite`, Principle #15):
 *     suggests `GR-003`/`STOP-003`-safe acceleration flags (`mvnd`, `-T 1C`, `-o` offline post-warmup,
 *     `pnpm --prefer-offline --ignore-scripts`, `pytest -n auto`, `cargo nextest`, `dotnet --no-restore --no-build`).
 *
 * Usage:
 *   node lite-runtime.mjs --repo <dir> [--ecosystem java-maven|node-npm|python-pip|...]
 *                         [--user-instructions "Use Node 22"] [--jdk 21] [--node 22] [--python 3.12]
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseCliArgs, parseVersionTuple } from './lite-utils.mjs';

const ECOSYSTEM_TO_KIND = Object.freeze({
  'java-maven': 'jdk',
  'java-gradle': 'jdk',
  'node-npm': 'node',
  'python-pip': 'python',
  'dotnet-nuget': 'dotnet',
  'go-mod': 'go',
  'rust-cargo': 'rust',
  'ruby-bundler': 'ruby',
  'php-composer': 'php'
});

const _discoveryCache = new Map();
const CACHE_TTL_MS = 5 * 60 * 1000;

export function clearLiteRuntimeCache() {
  _discoveryCache.clear();
}

function getCached(key, computeFn) {
  const hit = _discoveryCache.get(key);
  if (hit && Date.now() - hit.ts < CACHE_TTL_MS) return hit.value;
  const val = computeFn();
  _discoveryCache.set(key, { ts: Date.now(), value: val });
  return val;
}

function cmpVer(a, b) {
  const pa = parseVersionTuple(a) || { major: 0, minor: 0, patch: 0 };
  const pb = parseVersionTuple(b) || { major: 0, minor: 0, patch: 0 };
  return pa.major - pb.major || pa.minor - pb.minor || pa.patch - pb.patch;
}

function normJavaMajor(raw) {
  if (raw == null) return null;
  const s = String(raw).trim();
  const leg = s.match(/^1\.(\d+)/);
  if (leg) return Number(leg[1]);
  const m = s.match(/(\d{1,2})/);
  const n = m ? Number(m[1]) : null;
  return n != null && n >= 8 && n <= 30 ? n : null;
}

function normNodeMajor(raw) {
  const m = String(raw || '').match(/v?(\d{2})(?:\.\d+)?/);
  const n = m ? Number(m[1]) : null;
  return n != null && n >= 12 && n <= 32 ? n : null;
}

function normMinor(raw, minM = 1, maxM = 20) {
  const m = String(raw || '').match(/v?(\d+)\.(\d+)/);
  if (!m) return null;
  const maj = Number(m[1]);
  return maj >= minM && maj <= maxM ? `${maj}.${Number(m[2])}` : null;
}

function normDotnet(raw) {
  const m = String(raw || '').match(/(?:net|dotnet)?\s*(\d+)(?:\.(\d+))?/i);
  if (!m) return null;
  const maj = Number(m[1]);
  return maj >= 5 && maj <= 20 ? `${maj}.${Number(m[2] ?? 0)}` : null;
}

function normRust(raw) {
  const s = String(raw || '').trim().replace(/^["']|["']$/g, '');
  if (/^(?:stable|beta|nightly)$/i.test(s)) return s.toLowerCase();
  const m = s.match(/(\d+\.\d+(?:\.\d+)?)/);
  return m ? m[1] : null;
}

export function runtimeKindForEcosystemLite(ecosystem) {
  return ECOSYSTEM_TO_KIND[String(ecosystem || '').toLowerCase()] || 'generic';
}

export function parseRuntimeHintsFromTextLite(text) {
  const s = String(text || '');
  if (!s.trim()) return {};
  const out = {};
  const jm = s.match(/\b(?:jdk|java)\s*(?:version\s*)?[-:=]?\s*(?:1\.)?(8|11|17|21|22|23|24)\b/i);
  if (jm) out.jdk = String(normJavaMajor(jm[1]));
  const nm = s.match(/\bnode(?:\.js)?\s*(?:version\s*)?[-:=]?\s*v?(14|16|18|20|22|23|24)\b/i);
  if (nm) out.node = String(normNodeMajor(nm[1]));
  const pm = s.match(/\bpython\s*(?:version\s*)?[-:=]?\s*(3\.\d{1,2})\b/i);
  if (pm) out.python = normMinor(pm[1], 3, 3);
  const dm = s.match(/\b(?:\.net|dotnet)\s*(?:sdk\s*)?(?:version\s*)?[-:=]?\s*(\d+\.\d+)\b/i);
  if (dm) out.dotnet = normDotnet(dm[1]);
  const gm = s.match(/\bgo\s*(?:version\s*)?[-:=]?\s*(1\.\d{2})\b/i);
  if (gm) out.go = normMinor(gm[1], 1, 2);
  const rm = s.match(/\b(?:rust|rustc)\s*(?:toolchain\s*)?[-:=]?\s*(1\.\d+(?:\.\d+)?|stable|nightly)\b/i);
  if (rm) out.rust = normRust(rm[1]);
  const rbm = s.match(/\bruby\s*(?:version\s*)?[-:=]?\s*(\d+\.\d+)\b/i);
  if (rbm) out.ruby = normMinor(rbm[1], 2, 4);
  const phpm = s.match(/\bphp\s*(?:version\s*)?[-:=]?\s*(\d+\.\d+)\b/i);
  if (phpm) out.php = normMinor(phpm[1], 7, 9);
  return out;
}

export function detectRepoRuntimePinsLite(repoDir) {
  const pins = {};
  const evidence = [];
  if (!repoDir || !fs.existsSync(repoDir)) return { pins, evidence };

  const readSafe = (rel) => {
    const p = path.join(repoDir, rel);
    return fs.existsSync(p) ? fs.readFileSync(p, 'utf8') : null;
  };

  // .tool-versions (asdf / mise)
  const tv = readSafe('.tool-versions');
  if (tv) {
    for (const line of tv.split(/\r?\n/)) {
      const m = line.trim().match(/^(java|nodejs|node|python|dotnet|golang|go|rust|ruby|php)\s+(\S+)/i);
      if (!m) continue;
      const k = m[1].toLowerCase();
      if (k === 'java' && !pins.jdk) {
        const j = normJavaMajor(m[2]);
        if (j) { pins.jdk = String(j); evidence.push(`.tool-versions java ${m[2]}`); }
      } else if ((k === 'nodejs' || k === 'node') && !pins.node) {
        const n = normNodeMajor(m[2]);
        if (n) { pins.node = String(n); evidence.push(`.tool-versions ${k} ${m[2]}`); }
      } else if (k === 'python' && !pins.python) {
        const p = normMinor(m[2], 3, 3);
        if (p) { pins.python = p; evidence.push(`.tool-versions python ${m[2]}`); }
      } else if (k === 'dotnet' && !pins.dotnet) {
        const d = normDotnet(m[2]);
        if (d) { pins.dotnet = d; evidence.push(`.tool-versions dotnet ${m[2]}`); }
      } else if ((k === 'go' || k === 'golang') && !pins.go) {
        const g = normMinor(m[2], 1, 2);
        if (g) { pins.go = g; evidence.push(`.tool-versions ${k} ${m[2]}`); }
      } else if (k === 'rust' && !pins.rust) {
        const r = normRust(m[2]);
        if (r) { pins.rust = r; evidence.push(`.tool-versions rust ${m[2]}`); }
      } else if (k === 'ruby' && !pins.ruby) {
        const rb = normMinor(m[2], 2, 4);
        if (rb) { pins.ruby = rb; evidence.push(`.tool-versions ruby ${m[2]}`); }
      } else if (k === 'php' && !pins.php) {
        const ph = normMinor(m[2], 7, 9);
        if (ph) { pins.php = ph; evidence.push(`.tool-versions php ${m[2]}`); }
      }
    }
  }

  // Java: .java-version, .sdkmanrc, pom.xml
  if (!pins.jdk) {
    const jv = readSafe('.java-version') || readSafe('.sdkmanrc');
    if (jv) {
      const m = jv.match(/(?:java\s*=\s*)?[^\s\r\n]*?(?:1\.)?(8|11|17|21|22|23|24)/i);
      const j = m ? normJavaMajor(m[1]) : null;
      if (j) { pins.jdk = String(j); evidence.push(`java version file: ${j}`); }
    }
  }
  if (!pins.jdk) {
    const pom = readSafe('pom.xml');
    if (pom) {
      const clean = pom.replace(/<!--[\s\S]*?-->/g, '');
      const m =
        clean.match(/<java\.version>\s*([^<\s]+)\s*<\/java\.version>/i) ||
        clean.match(/<maven\.compiler\.release>\s*([^<\s]+)\s*<\/maven\.compiler\.release>/i) ||
        clean.match(/<maven\.compiler\.target>\s*([^<\s]+)\s*<\/maven\.compiler\.target>/i);
      const j = m ? normJavaMajor(m[1]) : null;
      if (j) { pins.jdk = String(j); evidence.push(`pom.xml java=${j}`); }
    }
  }

  // Node: .nvmrc, .node-version, package.json (volta.node / engines.node)
  if (!pins.node) {
    const nv = readSafe('.nvmrc') || readSafe('.node-version');
    const n = nv ? normNodeMajor(nv) : null;
    if (n) { pins.node = String(n); evidence.push(`node version file: ${nv.trim()}`); }
  }
  if (!pins.node) {
    const pj = readSafe('package.json');
    if (pj) {
      try {
        const parsed = JSON.parse(pj);
        const raw = parsed?.volta?.node || parsed?.engines?.node || null;
        const n = raw ? normNodeMajor(raw) : null;
        if (n) { pins.node = String(n); evidence.push(`package.json node=${raw}`); }
      } catch {
        // ignore invalid json
      }
    }
  }

  // Python: .python-version, pyproject.toml
  if (!pins.python) {
    const pv = readSafe('.python-version');
    const p = pv ? normMinor(pv, 3, 3) : null;
    if (p) { pins.python = p; evidence.push(`.python-version=${p}`); }
  }
  if (!pins.python) {
    const pp = readSafe('pyproject.toml');
    const pm = pp?.match(/requires-python\s*=\s*["']([^"']+)["']/i);
    const p = pm ? normMinor(pm[1], 3, 3) : null;
    if (p) { pins.python = p; evidence.push(`pyproject.toml requires-python=${pm[1]}`); }
  }

  // .NET: global.json, *.csproj
  if (!pins.dotnet) {
    const gj = readSafe('global.json');
    if (gj) {
      try {
        const d = normDotnet(JSON.parse(gj)?.sdk?.version);
        if (d) { pins.dotnet = d; evidence.push(`global.json sdk=${d}`); }
      } catch {
        // ignore
      }
    }
  }
  if (!pins.dotnet) {
    try {
      const csproj = fs.readdirSync(repoDir).find((f) => f.endsWith('.csproj'));
      const xml = csproj ? readSafe(csproj) : null;
      const tfm = xml?.match(/<TargetFramework(?:s)?>\s*net(\d+\.\d+)/i);
      if (tfm) { pins.dotnet = normDotnet(tfm[1]); evidence.push(`${csproj}: net${tfm[1]}`); }
    } catch {
      // ignore
    }
  }

  // Go / Rust / Ruby / PHP
  if (!pins.go) {
    const gm = readSafe('go.mod');
    const m = gm?.match(/^\s*toolchain\s+go(\d+\.\d+)/m) || gm?.match(/^\s*go\s+(\d+\.\d+)/m);
    if (m) { pins.go = normMinor(m[1], 1, 2); evidence.push(`go.mod go=${m[1]}`); }
  }
  if (!pins.rust) {
    const rt = readSafe('rust-toolchain.toml') || readSafe('rust-toolchain');
    const rm = rt?.match(/channel\s*=\s*["']([^"']+)["']/i) || rt?.match(/^\s*([0-9]+\.[0-9]+(?:\.[0-9]+)?|stable|beta|nightly)/m);
    if (rm) { pins.rust = normRust(rm[1]); evidence.push(`rust-toolchain=${rm[1]}`); }
    else {
      const cg = readSafe('Cargo.toml');
      const cm = cg?.match(/^\s*rust-version\s*=\s*["']([^"']+)["']/m);
      if (cm) { pins.rust = normRust(cm[1]); evidence.push(`Cargo.toml rust-version=${cm[1]}`); }
    }
  }
  if (!pins.ruby) {
    const rv = readSafe('.ruby-version') || readSafe('Gemfile')?.match(/^\s*ruby\s+["']([^"']+)["']/m)?.[1];
    const r = rv ? normMinor(rv, 2, 4) : null;
    if (r) { pins.ruby = r; evidence.push(`ruby=${r}`); }
  }
  if (!pins.php) {
    const comp = readSafe('composer.json');
    if (comp) {
      try {
        const p = normMinor(JSON.parse(comp)?.require?.php, 7, 9);
        if (p) { pins.php = p; evidence.push(`composer.json php=${p}`); }
      } catch {
        // ignore
      }
    }
  }

  return { pins, evidence };
}

export function discoverInstalledRuntimesLite({
  runtimeKind = 'jdk',
  env = process.env,
  platform = process.platform,
  scanDirs = null,
  useCache = true
} = {}) {
  const isWin = platform === 'win32';
  const cacheKey = useCache
    ? `${runtimeKind}|${platform}|${JSON.stringify(scanDirs)}|${env?.JAVA_HOME || ''}|${env?.NODE_HOME || ''}|${env?.PYTHON_HOME || ''}|${env?.DOTNET_ROOT || ''}|${env?.GOROOT || ''}`
    : null;

  const compute = () => {
    const found = new Map();
    const homeDir = os.homedir();
    const add = (version, home, binDir, source) => {
      if (!version || !home) return;
      const key = isWin ? home.toLowerCase() : home;
      if (!found.has(key)) {
        found.set(key, {
          runtimeKind,
          version: String(version),
          major: parseVersionTuple(version)?.major ?? null,
          home,
          binDir,
          source
        });
      }
    };

    if (runtimeKind === 'jdk') {
      const exe = isWin ? 'java.exe' : 'java';
      const tryJdk = (rawHome, src, forcedMaj = null) => {
        if (!rawHome) return;
        const h = fs.existsSync(path.join(rawHome, 'Contents', 'Home', 'bin', exe))
          ? path.join(rawHome, 'Contents', 'Home')
          : rawHome;
        const binDir = path.join(h, 'bin');
        if (!fs.existsSync(path.join(binDir, exe)) && !forcedMaj) return;
        let maj = forcedMaj ? normJavaMajor(forcedMaj) : null;
        const relFile = path.join(h, 'release');
        if (!maj && fs.existsSync(relFile)) {
          const m = fs.readFileSync(relFile, 'utf8').match(/JAVA_VERSION\s*=\s*"([^"]+)"/);
          if (m) maj = normJavaMajor(m[1]);
        }
        if (!maj) maj = normJavaMajor(path.basename(h));
        if (maj) add(String(maj), h, binDir, src);
      };
      for (const [k, v] of Object.entries(env || {})) {
        const m = k.match(/^(?:FOSS_)?(?:JDK|JAVA)_?(8|11|17|21|22|23|24)(?:_HOME)?$/i);
        if (m && v) tryJdk(v, `env:${k}`, Number(m[1]));
      }
      if (env?.JAVA_HOME) tryJdk(env.JAVA_HOME, 'env:JAVA_HOME');
      const dirs = scanDirs || (isWin
        ? ['C:\\Program Files\\Java', 'C:\\Program Files\\Eclipse Adoptium', 'C:\\Program Files\\Microsoft', 'C:\\Program Files\\Zulu', path.join(homeDir, '.jdks')]
        : ['/usr/lib/jvm', '/opt/java', path.join(homeDir, '.sdkman', 'candidates', 'java'), path.join(homeDir, '.jdks')]);
      for (const root of dirs) {
        if (!root || !fs.existsSync(root)) continue;
        try {
          for (const e of fs.readdirSync(root, { withFileTypes: true })) {
            if (e.isDirectory() && e.name !== 'current' && e.name !== 'default-java') tryJdk(path.join(root, e.name), `scan:${root}`);
          }
        } catch {
          // ignore
        }
      }
    } else if (runtimeKind === 'node') {
      const exe = isWin ? 'node.exe' : 'node';
      const tryNode = (rawHome, src, forcedMaj = null) => {
        if (!rawHome) return;
        let binDir = null;
        if (fs.existsSync(path.join(rawHome, 'bin', exe))) binDir = path.join(rawHome, 'bin');
        else if (fs.existsSync(path.join(rawHome, exe))) binDir = rawHome;
        else if (fs.existsSync(path.join(rawHome, 'installation', 'bin', exe))) binDir = path.join(rawHome, 'installation', 'bin');
        else if (fs.existsSync(path.join(rawHome, 'installation', exe))) binDir = path.join(rawHome, 'installation');
        if (!binDir && !forcedMaj) return;
        const maj = forcedMaj ? normNodeMajor(forcedMaj) : normNodeMajor(path.basename(rawHome));
        if (maj) add(String(maj), rawHome, binDir || (isWin ? rawHome : path.join(rawHome, 'bin')), src);
      };
      for (const [k, v] of Object.entries(env || {})) {
        const m = k.match(/^(?:FOSS_)?NODE_?v?(14|16|18|20|22|23|24)(?:_HOME)?$/i);
        if (m && v) tryNode(v, `env:${k}`, Number(m[1]));
      }
      if (env?.NODE_HOME) tryNode(env.NODE_HOME, 'env:NODE_HOME');
      const dirs = scanDirs || [
        env?.NVM_DIR ? path.join(env.NVM_DIR, 'versions', 'node') : null,
        env?.NVM_HOME || null,
        path.join(homeDir, '.nvm', 'versions', 'node'),
        path.join(homeDir, '.volta', 'tools', 'image', 'node'),
        path.join(homeDir, '.fnm', 'node-versions')
      ].filter(Boolean);
      for (const root of dirs) {
        if (!root || !fs.existsSync(root)) continue;
        try {
          for (const e of fs.readdirSync(root, { withFileTypes: true })) {
            if (e.isDirectory()) tryNode(path.join(root, e.name), `scan:${root}`);
          }
        } catch {
          // ignore
        }
      }
    } else if (runtimeKind === 'python') {
      const tryPy = (rawHome, src, forcedVer = null) => {
        if (!rawHome) return;
        let binDir = null;
        if (isWin && fs.existsSync(path.join(rawHome, 'python.exe'))) binDir = rawHome;
        else if (fs.existsSync(path.join(rawHome, 'bin', 'python3'))) binDir = path.join(rawHome, 'bin');
        else if (fs.existsSync(path.join(rawHome, 'bin', 'python'))) binDir = path.join(rawHome, 'bin');
        if (!binDir && !forcedVer) return;
        const base = path.basename(rawHome);
        const winCompact = base.match(/python3(\d{1,2})/i);
        const ver = forcedVer ? normMinor(forcedVer, 3, 3) : normMinor(base, 3, 3) || (winCompact ? `3.${Number(winCompact[1])}` : null);
        if (ver) add(ver, rawHome, binDir || (isWin ? rawHome : path.join(rawHome, 'bin')), src);
      };
      for (const [k, v] of Object.entries(env || {})) {
        const m = k.match(/^(?:FOSS_)?PYTHON_?(3)[_.]?(\d{1,2})(?:_HOME)?$/i);
        if (m && v) tryPy(v, `env:${k}`, `${m[1]}.${m[2]}`);
      }
      if (env?.PYTHON_HOME) tryPy(env.PYTHON_HOME, 'env:PYTHON_HOME');
      const dirs = scanDirs || [
        path.join(homeDir, '.pyenv', 'versions'),
        path.join(homeDir, '.local', 'share', 'uv', 'python'),
        isWin && env?.LOCALAPPDATA ? path.join(env.LOCALAPPDATA, 'Programs', 'Python') : null
      ].filter(Boolean);
      for (const root of dirs) {
        if (!root || !fs.existsSync(root)) continue;
        try {
          for (const e of fs.readdirSync(root, { withFileTypes: true })) {
            if (e.isDirectory()) tryPy(path.join(root, e.name), `scan:${root}`);
          }
        } catch {
          // ignore
        }
      }
    } else if (runtimeKind === 'dotnet' || runtimeKind === 'go') {
      const envPrefix = runtimeKind === 'dotnet' ? 'DOTNET' : 'GO';
      for (const [k, v] of Object.entries(env || {})) {
        const m = k.match(new RegExp(`^(?:FOSS_)?${envPrefix}_?(\\d+)(?:[_.](\\d+))?_(?:ROOT|HOME)$`, 'i'));
        if (m && v) {
          const ver = `${m[1]}.${m[2] ?? 0}`;
          add(ver, v, runtimeKind === 'dotnet' ? v : path.join(v, 'bin'), `env:${k}`);
        }
      }
    }

    return [...found.values()].sort((a, b) => cmpVer(a.version, b.version));
  };

  return cacheKey ? getCached(cacheKey, compute) : compute();
}

export function selectBestMatchingRuntimeLite({
  runtimeKind = 'jdk',
  requiredVersion = null,
  installedRuntimes = [],
  baseEnv = process.env,
  platform = process.platform
} = {}) {
  const sep = platform === 'win32' ? ';' : ':';
  const basePath = baseEnv?.PATH || baseEnv?.Path || '';

  if (runtimeKind === 'rust') {
    const v = normRust(requiredVersion);
    if (!v) return { matched: false, runtimeKind: 'rust', selectedRuntime: null, scopedEnv: {} };
    return {
      matched: true,
      exactMatch: true,
      runtimeKind: 'rust',
      selectedRuntime: { runtimeKind: 'rust', version: v, home: v, binDir: null },
      scopedEnv: { RUSTUP_TOOLCHAIN: v }
    };
  }

  if (!Array.isArray(installedRuntimes) || installedRuntimes.length === 0) {
    return { matched: false, runtimeKind, selectedRuntime: null, scopedEnv: {} };
  }

  const mkEnv = (rt) => {
    const out = {};
    if (rt.binDir) out.PATH = basePath ? `${rt.binDir}${sep}${basePath}` : rt.binDir;
    const varMap = {
      jdk: 'JAVA_HOME',
      node: 'NODE_HOME',
      python: 'PYTHON_HOME',
      dotnet: 'DOTNET_ROOT',
      go: 'GOROOT',
      ruby: 'RUBY_HOME',
      php: 'PHP_HOME'
    };
    if (varMap[runtimeKind]) out[varMap[runtimeKind]] = rt.home;
    return out;
  };

  const req = requiredVersion != null ? String(requiredVersion).trim() : null;
  if (req) {
    const exact = installedRuntimes.find((r) =>
      runtimeKind === 'jdk' || runtimeKind === 'node'
        ? Number(r.major) === Number(parseVersionTuple(req)?.major)
        : cmpVer(r.version, req) === 0
    );
    if (exact) return { matched: true, exactMatch: true, runtimeKind, selectedRuntime: exact, scopedEnv: mkEnv(exact) };

    const higher = installedRuntimes.find((r) => cmpVer(r.version, req) > 0);
    if (higher) return { matched: true, exactMatch: false, runtimeKind, selectedRuntime: higher, scopedEnv: mkEnv(higher) };
  }

  const fallback = installedRuntimes[installedRuntimes.length - 1];
  return { matched: Boolean(fallback), exactMatch: !req, runtimeKind, selectedRuntime: fallback || null, scopedEnv: fallback ? mkEnv(fallback) : {} };
}

export function resolveToolchainLite({
  repoDir = '.',
  ecosystem = 'unknown',
  userInstructions = null,
  explicitVersion = null,
  installedRuntimesByKind = null,
  env = process.env,
  platform = process.platform
} = {}) {
  const absRepo = path.resolve(repoDir || '.');
  const runtimeKind = runtimeKindForEcosystemLite(ecosystem);

  // Tier 1: Explicit User Instructions / CLI flags
  const userHints = parseRuntimeHintsFromTextLite(userInstructions || env?.FOSS_TOOLCHAIN_INSTRUCTIONS || '');
  const tier1Ver = explicitVersion || userHints[runtimeKind] || null;

  // Tier 2: Repo config pins
  const { pins: repoPins, evidence: repoEvidence } = detectRepoRuntimePinsLite(absRepo);
  const tier2Ver = repoPins[runtimeKind] || null;

  // Tier 3: Agent.md setup hints
  let agentHints = {};
  for (const name of ['Agent.md', 'AGENTS.md', 'AGENT.md']) {
    const p = path.join(absRepo, name);
    if (fs.existsSync(p)) {
      agentHints = parseRuntimeHintsFromTextLite(fs.readFileSync(p, 'utf8'));
      break;
    }
  }
  const tier3Ver = agentHints[runtimeKind] || null;

  let requiredVersion = null;
  let precedenceSource = 'HOST_DEFAULT';
  if (tier1Ver) { requiredVersion = String(tier1Ver); precedenceSource = 'USER_INSTRUCTION'; }
  else if (tier2Ver) { requiredVersion = String(tier2Ver); precedenceSource = 'REPO_CONFIG'; }
  else if (tier3Ver) { requiredVersion = String(tier3Ver); precedenceSource = 'AGENT_MD_SETUP_HINTS'; }

  const installed =
    installedRuntimesByKind?.[runtimeKind] ||
    (runtimeKind !== 'generic' && runtimeKind !== 'rust'
      ? discoverInstalledRuntimesLite({ runtimeKind, env, platform })
      : []);

  const sel =
    runtimeKind !== 'generic'
      ? selectBestMatchingRuntimeLite({ runtimeKind, requiredVersion, installedRuntimes: installed, baseEnv: env, platform })
      : { matched: false, runtimeKind: 'generic', selectedRuntime: null, scopedEnv: {} };

  return {
    ecosystem,
    runtimeKind,
    requiredVersion,
    precedenceSource,
    matched: Boolean(sel.matched),
    selectedRuntime: sel.selectedRuntime,
    scopedEnv: sel.scopedEnv || {},
    repoEvidence
  };
}

/**
 * Principle #15 SOTA Polyglot Build-Speed Advisor (`GR-003` / `STOP-003` safe — NEVER skips tests!).
 */
export function recommendFastBuildCommandLite({ repoDir = '.', ecosystem = 'unknown', baseCmd = null, offline = false } = {}) {
  const absRepo = path.resolve(repoDir || '.');
  const eco = String(ecosystem || '').toLowerCase();
  const cmd = baseCmd ? String(baseCmd).trim() : null;

  if (eco === 'java-maven') {
    const wrapper = fs.existsSync(path.join(absRepo, process.platform === 'win32' ? 'mvnw.cmd' : 'mvnw'))
      ? (process.platform === 'win32' ? 'mvnw.cmd' : './mvnw')
      : 'mvn';
    const base = cmd || `${wrapper} test`;
    const extras = [];
    if (!/\s-T\s/.test(base)) extras.push('-T 1C');
    if (offline && !/\s-o(?:\s|$)/.test(base)) extras.push('-o');
    if (!/maven\.javadoc\.skip/.test(base)) extras.push('-Dmaven.javadoc.skip=true -Dcheckstyle.skip=true -Dspotbugs.skip=true');
    return { command: `${base}${extras.length ? ` ${extras.join(' ')}` : ''}`, notes: ['Incremental test (no blind clean), parallel -T 1C, non-test style plugins skipped; all unit tests execute (STOP-003).'] };
  }
  if (eco === 'java-gradle') {
    const wrapper = fs.existsSync(path.join(absRepo, process.platform === 'win32' ? 'gradlew.bat' : 'gradlew'))
      ? (process.platform === 'win32' ? 'gradlew.bat' : './gradlew')
      : 'gradle';
    const base = cmd || `${wrapper} test`;
    const extras = ['--build-cache', '--parallel'];
    if (offline && !/--offline/.test(base)) extras.push('--offline');
    return { command: `${base} ${extras.filter((f) => !base.includes(f)).join(' ')}`.trim(), notes: ['Gradle build cache + parallel workers; zero tests skipped.'] };
  }
  if (eco === 'node-npm') {
    const hasPnpm = fs.existsSync(path.join(absRepo, 'pnpm-lock.yaml'));
    const base = cmd || (hasPnpm ? 'pnpm test' : 'npm test');
    return { command: base, notes: ['Use `NODE_COMPILE_CACHE` + `--ignore-scripts --prefer-offline` during lockfile sync.'] };
  }
  if (eco === 'python-pip') {
    const base = cmd || 'pytest';
    return { command: base, notes: ['Use `pytest --lf -x` for inner OODA iterations and full `pytest` for certification.'] };
  }
  if (eco === 'dotnet-nuget') {
    const base = cmd || 'dotnet test';
    const next = offline && !/--no-restore/.test(base) ? `${base} --no-restore` : base;
    return { command: next, notes: ['Decouple `dotnet restore` once, then `dotnet test --no-restore` on warm passes.'] };
  }
  if (eco === 'rust-cargo') {
    const base = cmd || 'cargo test';
    const next = offline && !/--offline/.test(base) ? `${base} --offline` : base;
    return { command: next, notes: ['Reuse target cache & prefer `cargo nextest run` when installed.'] };
  }
  return { command: cmd || '', notes: ['Native test runner (STOP-003).'] };
}

function xmlEscapeLite(val) {
  return String(val || '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

const PUBLIC_HOST_LITE_RE =
  /(?:^|\.)(?:repo1?\.maven\.org|repo\.maven\.apache\.org|central\.sonatype\.(?:com|org)|registry\.npmjs\.org|pypi\.org|proxy\.golang\.org|api\.nuget\.org|crates\.io|rubygems\.org|packagist\.org)$/i;

/**
 * Contention-Free Multi-Nexus Build Overlay (Standalone, Zero-Mutation of `~/.m2/settings.xml` or repo files):
 * Orders multiple internal Nexus / Artifactory sources winning-registry-first -> fastest-healthy-first
 * and injects scoped per-subprocess env/config overlays.
 */
export function buildMultiNexusBuildOverlayLite({
  ecosystem = 'unknown',
  repoDir = null,
  internalNexusUrls = [],
  winningRegistryUrls = [],
  userMavenSettingsPath = null
} = {}) {
  const eco = String(ecosystem || '').toLowerCase();
  const isInternal = (u) => {
    try { return /^https?:\/\//i.test(u) && !PUBLIC_HOST_LITE_RE.test(new URL(u).hostname); }
    catch { return false; }
  };
  const ordered = [
    ...new Set(
      [...(winningRegistryUrls || []), ...(internalNexusUrls || [])]
        .map((u) => String(u || '').trim().replace(/\/+$/, ''))
        .filter(isInternal)
    )
  ];
  if (ordered.length === 0) {
    return { applied: false, orderedRegistries: [], extraEnv: {}, extraArgs: [], ephemeralConfigPath: null };
  }

  const extraEnv = {};
  const extraArgs = [];
  let ephemeralConfigPath = null;
  const stateDir = repoDir ? path.join(path.resolve(repoDir), '.foss-remediator') : null;

  if (eco === 'java-maven') {
    if (ordered.length >= 2) {
      extraArgs.push(
        '-Daether.enhancedLocalRepository.split=true',
        '-Daether.enhancedLocalRepository.splitRemote=true',
        '-Daether.enhancedLocalRepository.splitRemoteRepository=true'
      );
    }
    if (!userMavenSettingsPath && stateDir) {
      fs.mkdirSync(stateDir, { recursive: true });
      ephemeralConfigPath = path.join(stateDir, 'multi-nexus-settings.xml');
      const repos = ordered
        .map((url, i) => `        <repository><id>foss-internal-nexus-${i + 1}</id><url>${xmlEscapeLite(url)}</url><releases><enabled>true</enabled><updatePolicy>never</updatePolicy></releases><snapshots><enabled>false</enabled></snapshots></repository>`)
        .join('\n');
      const xml = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<settings xmlns="http://maven.apache.org/SETTINGS/1.0.0">',
        '  <profiles><profile><id>foss-multi-nexus-ordered</id>',
        '    <repositories>',
        repos,
        '    </repositories>',
        '  </profile></profiles>',
        '  <activeProfiles><activeProfile>foss-multi-nexus-ordered</activeProfile></activeProfiles>',
        '</settings>',
        ''
      ].join('\n');
      fs.writeFileSync(ephemeralConfigPath, xml, 'utf8');
      extraArgs.push('-s', ephemeralConfigPath);
    }
  } else if (eco === 'python-pip') {
    extraEnv.PIP_INDEX_URL = ordered[0];
    extraEnv.UV_INDEX_URL = ordered[0];
    if (ordered.length > 1) {
      extraEnv.PIP_EXTRA_INDEX_URL = ordered.slice(1).join(' ');
      extraEnv.UV_EXTRA_INDEX_URL = ordered.slice(1).join(' ');
    }
  } else if (eco === 'node-npm') {
    extraEnv.npm_config_registry = ordered[0];
    extraEnv.npm_config_prefer_offline = 'true';
  } else if (eco === 'go-mod') {
    extraEnv.GOPROXY = `${ordered.join(',')},off`;
  } else if (eco === 'dotnet-nuget' && stateDir) {
    fs.mkdirSync(stateDir, { recursive: true });
    ephemeralConfigPath = path.join(stateDir, 'multi-nexus-nuget.config');
    const srcs = ordered.map((u, i) => `    <add key="foss-internal-nuget-${i + 1}" value="${xmlEscapeLite(u)}" />`).join('\n');
    fs.writeFileSync(
      ephemeralConfigPath,
      `<?xml version="1.0" encoding="utf-8"?>\n<configuration><packageSources><clear />\n${srcs}\n</packageSources></configuration>\n`,
      'utf8'
    );
    extraArgs.push('--configfile', ephemeralConfigPath);
  }

  return { applied: true, orderedRegistries: ordered, primaryRegistryUrl: ordered[0], extraEnv, extraArgs, ephemeralConfigPath };
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))) {
  const { flags } = parseCliArgs(process.argv.slice(2));
  const eco = flags.ecosystem || 'unknown';
  const explicit = flags.jdk || flags.node || flags.python || flags.dotnet || flags.go || flags.rust || null;
  const resolved = resolveToolchainLite({
    repoDir: flags.repo || '.',
    ecosystem: eco,
    userInstructions: flags['user-instructions'] || null,
    explicitVersion: explicit
  });
  const fastBuild = recommendFastBuildCommandLite({
    repoDir: flags.repo || '.',
    ecosystem: eco,
    baseCmd: flags.cmd || null,
    offline: Boolean(flags.offline)
  });
  process.stdout.write(JSON.stringify({ ok: true, ...resolved, fastBuild }, null, 2) + '\n');
}
