/**
 * Dynamic Polyglot Toolchain Setup Precedence, Best-Effort Confluence Setup Extraction &
 * Contention-Free Per-Subprocess Build Runtime Resolver (JDK, Node/npm, Python, .NET, Go, Rust, Ruby, PHP)
 *
 * Strict 4-Tier Setup Precedence:
 *   1. USER_INSTRUCTION       — Explicit user instructions / CLI flags / env overrides / Agent.md toolchain block
 *   2. REPO_CONFIG            — Repo manifests & version pins (pom.xml, effective parent POM, .sdkmanrc,
 *                               .tool-versions, .java-version, .nvmrc, .node-version, package.json engines.node,
 *                               .python-version, pyproject.toml, global.json, *.csproj, go.mod,
 *                               rust-toolchain.toml, Cargo.toml, .ruby-version, Gemfile, composer.json)
 *   3. CONFLUENCE_SETUP_GUIDE — Best-effort internal Confluence setup guides & internal Nexus/Artifactory URLs
 *   4. HOST_DEFAULT           — Active host runtime auto-detection
 *
 * Zero Global Mutation & O(1) Cached Discovery Guarantee:
 *   - Discovered host runtimes are memoized in-process per `(kind, platform, envFingerprint, scanDirs)`
 *     so 200-repo portfolio scans avoid repeated filesystem `stat`/`readdir` storms.
 *   - Returns a scoped per-subprocess env overlay (`JAVA_HOME`/`NODE_HOME`/`PYTHON_HOME`/`DOTNET_ROOT`/
 *     `GOROOT`/`RUSTUP_TOOLCHAIN`/`RUBY_HOME`/`PHP_HOME` + prepended `PATH`) without mutating `process.env`,
 *     enabling contention-free concurrent builds across different runtime versions (e.g. Node 18 + Node 22,
 *     JDK 17 + JDK 21, Python 3.10 + Python 3.12).
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { discoverInternalRegistryUrls, isPublicRegistryUrl, parseNexusUrls } from './nexus-registry.mjs';

export const SETUP_PRECEDENCE_ORDER = Object.freeze([
  'USER_INSTRUCTION',
  'REPO_CONFIG',
  'CONFLUENCE_SETUP_GUIDE',
  'HOST_DEFAULT'
]);

const CLASSFILE_MAJOR_TO_JDK = Object.freeze({
  52: 8,
  55: 11,
  58: 14,
  59: 15,
  60: 16,
  61: 17,
  62: 18,
  63: 19,
  64: 20,
  65: 21,
  66: 22,
  67: 23,
  68: 24,
  69: 25
});

const ECOSYSTEM_TO_RUNTIME_KIND = Object.freeze({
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

const _runtimeDiscoveryCache = new Map();
const RUNTIME_CACHE_TTL_MS = 5 * 60 * 1000;

export function clearRuntimeDiscoveryCache() {
  _runtimeDiscoveryCache.clear();
}

function getCachedRuntimeList(cacheKey, computeFn) {
  const hit = _runtimeDiscoveryCache.get(cacheKey);
  if (hit && Date.now() - hit.ts < RUNTIME_CACHE_TTL_MS) {
    return hit.value;
  }
  const value = computeFn();
  _runtimeDiscoveryCache.set(cacheKey, { ts: Date.now(), value });
  return value;
}

function parseSemverParts(raw) {
  const m = String(raw || '').match(/(\d+)(?:\.(\d+))?(?:\.(\d+))?/);
  if (!m) return null;
  return { major: Number(m[1]), minor: Number(m[2] ?? 0), patch: Number(m[3] ?? 0) };
}

function compareRuntimeVersions(a, b) {
  const pa = parseSemverParts(a) || { major: 0, minor: 0, patch: 0 };
  const pb = parseSemverParts(b) || { major: 0, minor: 0, patch: 0 };
  return pa.major - pb.major || pa.minor - pb.minor || pa.patch - pb.patch;
}

function normalizeJavaMajor(raw) {
  if (raw == null) return null;
  const s = String(raw).trim();
  if (!s) return null;
  const legacy = s.match(/^1\.(\d+)/);
  if (legacy) return Number(legacy[1]);
  const m = s.match(/(\d{1,2})/);
  if (!m) return null;
  const num = Number(m[1]);
  return num >= 8 && num <= 30 ? num : null;
}

function normalizeNodeMajor(raw) {
  if (raw == null) return null;
  const m = String(raw).match(/v?(\d{2})(?:\.\d+)?/);
  if (!m) return null;
  const n = Number(m[1]);
  return n >= 12 && n <= 32 ? n : null;
}

function normalizeMinorVersion(raw, minMajor = 1, maxMajor = 20) {
  if (raw == null) return null;
  const m = String(raw).match(/v?(\d+)\.(\d+)/);
  if (!m) return null;
  const maj = Number(m[1]);
  if (maj < minMajor || maj > maxMajor) return null;
  return `${maj}.${Number(m[2])}`;
}

function normalizeDotnetVersion(raw) {
  if (raw == null) return null;
  const m = String(raw).match(/(?:net|dotnet)?\s*(\d+)(?:\.(\d+))?/i);
  if (!m) return null;
  const maj = Number(m[1]);
  if (maj < 5 || maj > 20) return null;
  return `${maj}.${Number(m[2] ?? 0)}`;
}

function normalizeRustVersion(raw) {
  if (raw == null) return null;
  const s = String(raw).trim().replace(/^["']|["']$/g, '');
  if (/^(?:stable|beta|nightly)$/i.test(s)) return s.toLowerCase();
  const m = s.match(/(\d+\.\d+(?:\.\d+)?)/);
  return m ? m[1] : null;
}

export function runtimeKindForEcosystem(ecosystem) {
  return ECOSYSTEM_TO_RUNTIME_KIND[String(ecosystem || '').toLowerCase()] || 'generic';
}

function isConfluenceOrTrackerUrl(rawUrl) {
  return /confluence|\/wiki\/|viewpage\.action|\/display\/|jira\.|\/browse\/[A-Z]+-\d+/i.test(String(rawUrl || ''));
}

function looksLikeInternalRegistryUrl(rawUrl, contextLine = '') {
  const u = String(rawUrl || '').trim();
  if (!/^https?:\/\//i.test(u)) return false;
  if (isPublicRegistryUrl(u) || isConfluenceOrTrackerUrl(u)) return false;
  if (u.includes('${')) return false;
  return (
    /(?:nexus|artifactory|repository|repo|maven|npm|pypi|nuget|mirror|packages|artifacts)/i.test(u) ||
    /(?:nexus|artifactory|mirror|registry|repository|settings\.xml|npmrc|pip\.conf|maven\s+repo)/i.test(contextLine)
  );
}

/**
 * Extracts internal toolchain setup directives (JDK/Node/Python/.NET/Go/Rust/Ruby/PHP version hints,
 * Maven settings/profile flags, build commands, and internal Nexus/Artifactory URLs)
 * from freeform user instructions, Agent.md, or fetched internal Confluence setup guides.
 */
export function extractToolchainAndNexusFromText(text, { sourceLabel = 'text' } = {}) {
  const raw = String(text || '');
  const lines = raw.split(/\r?\n/);

  const nexusUrls = new Set();
  const extraMavenArgs = new Set();
  const setupNotes = [];
  let jdkMajor = null;
  let javaHome = null;
  let nodeMajor = null;
  let nodeHome = null;
  let pythonVersion = null;
  let pythonHome = null;
  let dotnetVersion = null;
  let dotnetRoot = null;
  let goVersion = null;
  let goRoot = null;
  let rustVersion = null;
  let rubyVersion = null;
  let phpVersion = null;
  let mavenSettingsPath = null;
  let customBuildCommand = null;

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) continue;

    // 1. Extract internal Nexus / Artifactory URLs (excluding public upstreams and Confluence links)
    const urls = line.match(/https?:\/\/[^\s)>"'`,;<]+/gi) || [];
    for (const candidate of urls) {
      const cleaned = candidate.replace(/[.,;:/]+$/, '');
      if (looksLikeInternalRegistryUrl(cleaned, line)) {
        nexusUrls.add(cleaned);
      }
    }

    // 2. Explicit runtime home paths
    if (!javaHome) {
      const m = line.match(/\bJAVA_HOME\s*[:=]\s*["']?([^"'\r\n;]+)["']?/i);
      if (m && !m[1].trim().startsWith('$') && !m[1].trim().startsWith('<')) javaHome = m[1].trim();
    }
    if (!nodeHome) {
      const m = line.match(/\bNODE_HOME\s*[:=]\s*["']?([^"'\r\n;]+)["']?/i);
      if (m && !m[1].trim().startsWith('$') && !m[1].trim().startsWith('<')) nodeHome = m[1].trim();
    }
    if (!pythonHome) {
      const m = line.match(/\bPYTHON_HOME\s*[:=]\s*["']?([^"'\r\n;]+)["']?/i);
      if (m && !m[1].trim().startsWith('$') && !m[1].trim().startsWith('<')) pythonHome = m[1].trim();
    }
    if (!dotnetRoot) {
      const m = line.match(/\bDOTNET_ROOT\s*[:=]\s*["']?([^"'\r\n;]+)["']?/i);
      if (m && !m[1].trim().startsWith('$') && !m[1].trim().startsWith('<')) dotnetRoot = m[1].trim();
    }
    if (!goRoot) {
      const m = line.match(/\bGOROOT\s*[:=]\s*["']?([^"'\r\n;]+)["']?/i);
      if (m && !m[1].trim().startsWith('$') && !m[1].trim().startsWith('<')) goRoot = m[1].trim();
    }

    // 3. JDK / Java version hints
    if (jdkMajor == null) {
      const jdkM =
        line.match(/\b(?:use|require[sd]?|build\s+with|compile\s+with|runtime|toolchain|target|set)?\s*(?:jdk|java(?:\s+version)?|openjdk|temurin|corretto|zulu|graalvm)[\s:=-]+(?:1\.)?(8|11|17|21|22|23|24)\b/i) ||
        line.match(/<(?:java\.version|maven\.compiler\.(?:release|source|target))>\s*(1\.8|8|11|17|21|22|23|24)\s*<\//i);
      if (jdkM) {
        jdkMajor = normalizeJavaMajor(jdkM[1]);
        if (jdkMajor != null) setupNotes.push(`${sourceLabel}: detected JDK ${jdkMajor} requirement`);
      }
    }

    // 4. Node.js / npm version hints
    if (nodeMajor == null) {
      const nodeM = line.match(/\b(?:node(?:\.?js)?|nvm\s+use|fnm\s+use|volta\s+pin\s+node@?)[\s:=v@-]+(14|16|18|20|22|23|24)(?:\.\d+)?\b/i);
      if (nodeM) {
        nodeMajor = normalizeNodeMajor(nodeM[1]);
        if (nodeMajor != null) setupNotes.push(`${sourceLabel}: detected Node.js ${nodeMajor} requirement`);
      }
    }

    // 5. Python version hints
    if (!pythonVersion) {
      const pyM = line.match(/\bpython\s*(?:version\s*[:=]?\s*)?(3\.(?:8|9|10|11|12|13|14))\b/i);
      if (pyM) {
        pythonVersion = normalizeMinorVersion(pyM[1], 3, 3);
        if (pythonVersion) setupNotes.push(`${sourceLabel}: detected Python ${pythonVersion} requirement`);
      }
    }

    // 6. .NET version hints
    if (!dotnetVersion) {
      const dnM = line.match(/\b(?:\.net|dotnet|net)\s*(?:sdk\s+)?(6\.0|7\.0|8\.0|9\.0|10\.0)\b/i);
      if (dnM) {
        dotnetVersion = normalizeDotnetVersion(dnM[1]);
        if (dotnetVersion) setupNotes.push(`${sourceLabel}: detected .NET ${dotnetVersion} requirement`);
      }
    }

    // 7. Go / Rust / Ruby / PHP version hints
    if (!goVersion) {
      const gm = line.match(/\b(?:golang|go\s+version|go\s+toolchain|use\s+go)[\s:=v-]+(1\.(?:19|20|21|22|23|24|25))\b/i);
      if (gm) {
        goVersion = normalizeMinorVersion(gm[1], 1, 2);
        if (goVersion) setupNotes.push(`${sourceLabel}: detected Go ${goVersion} requirement`);
      }
    }
    if (!rustVersion) {
      const rm = line.match(/\b(?:rust(?:c)?|rustup\s+toolchain)[\s:=v-]+(1\.\d+(?:\.\d+)?|stable|nightly)\b/i);
      if (rm) {
        rustVersion = normalizeRustVersion(rm[1]);
        if (rustVersion) setupNotes.push(`${sourceLabel}: detected Rust ${rustVersion} requirement`);
      }
    }
    if (!rubyVersion) {
      const rbm = line.match(/\bruby[\s:=v-]+(2\.\d+|3\.\d+)\b/i);
      if (rbm) {
        rubyVersion = normalizeMinorVersion(rbm[1], 2, 4);
        if (rubyVersion) setupNotes.push(`${sourceLabel}: detected Ruby ${rubyVersion} requirement`);
      }
    }
    if (!phpVersion) {
      const pm = line.match(/\bphp[\s:=v-]+(7\.\d+|8\.\d+)\b/i);
      if (pm) {
        phpVersion = normalizeMinorVersion(pm[1], 7, 9);
        if (phpVersion) setupNotes.push(`${sourceLabel}: detected PHP ${phpVersion} requirement`);
      }
    }

    // 8. Maven settings.xml & profiles (-s / --settings / -P)
    const settingsM =
      line.match(/(?:-s|--settings)\s+["']?([^\s"'`]+settings[^\s"'`]*\.xml)["']?/i) ||
      line.match(/maven[\s_-]*settings[\s_-]*(?:path|xml)?\s*[:=]\s*["']?([^\s"'`]+\.xml)["']?/i);
    if (settingsM && !mavenSettingsPath) {
      mavenSettingsPath = settingsM[1].trim();
      setupNotes.push(`${sourceLabel}: Maven settings ${mavenSettingsPath}`);
    }
    const profileM = line.match(/\bmvn[dw]?\b[^\n]*?\s(-P[A-Za-z0-9_,.-]+)/);
    if (profileM) {
      extraMavenArgs.add(profileM[1]);
    }

    // 9. Explicit toolchain build command directive (GR-003 enforced)
    if (!customBuildCommand) {
      const cmdM = line.match(/^\s*[-*]?\s*\*{0,2}(?:internal\s+)?(?:toolchain\s+)?build\s+command\*{0,2}\s*[:=]\s*`?([^`\r\n]+)`?$/i);
      if (cmdM) {
        const cmd = cmdM[1].trim();
        if (cmd && !/(-DskipTests|-Dmaven\.test\.skip|--skip-tests|--no-test)/i.test(cmd)) {
          customBuildCommand = cmd;
        }
      }
    }
  }

  return {
    sourceLabel,
    nexusUrls: Array.from(nexusUrls),
    jdkMajor,
    javaHome,
    nodeMajor,
    nodeHome,
    pythonVersion,
    pythonHome,
    dotnetVersion,
    dotnetRoot,
    goVersion,
    goRoot,
    rustVersion,
    rubyVersion,
    phpVersion,
    mavenSettingsPath,
    extraMavenArgs: Array.from(extraMavenArgs),
    customBuildCommand,
    setupNotes
  };
}

/**
 * Inspects repository-local configuration files across all 9 ecosystems
 * to determine the repository's native build runtime requirement.
 */
export function detectRepoConfigRuntime({
  repoDir = null,
  ecosystem = 'unknown',
  bomGraph = null,
  effectiveParentModel = null
} = {}) {
  const result = {
    jdkMajor: null,
    nodeMajor: null,
    pythonVersion: null,
    dotnetVersion: null,
    goVersion: null,
    rustVersion: null,
    rubyVersion: null,
    phpVersion: null,
    mavenSettingsPath: null,
    extraMavenArgs: [],
    evidence: []
  };

  if (effectiveParentModel?.effectiveJavaVersion != null) {
    const maj = normalizeJavaMajor(effectiveParentModel.effectiveJavaVersion);
    if (maj != null) {
      result.jdkMajor = maj;
      result.evidence.push(`effective-parent-pom: java.version=${maj}`);
    }
  }
  if (result.jdkMajor == null && bomGraph?.javaVersion != null) {
    const maj = normalizeJavaMajor(bomGraph.javaVersion);
    if (maj != null) {
      result.jdkMajor = maj;
      result.evidence.push(`pom.xml: java.version=${maj}`);
    }
  }

  if (!repoDir || !fs.existsSync(repoDir)) return result;

  const readSafe = (rel) => {
    const full = path.join(repoDir, rel);
    if (!fs.existsSync(full)) return null;
    try {
      return fs.readFileSync(full, 'utf8');
    } catch {
      return null;
    }
  };

  // Java / Maven / Gradle pin files
  if (result.jdkMajor == null) {
    const pom = readSafe('pom.xml');
    if (pom) {
      const m =
        pom.match(/<java\.version>\s*([^<\s]+)\s*<\/java\.version>/i) ||
        pom.match(/<maven\.compiler\.release>\s*([^<\s]+)\s*<\/maven\.compiler\.release>/i) ||
        pom.match(/<maven\.compiler\.target>\s*([^<\s]+)\s*<\/maven\.compiler\.target>/i) ||
        pom.match(/<maven\.compiler\.source>\s*([^<\s]+)\s*<\/maven\.compiler\.source>/i) ||
        pom.match(/<release>\s*(1\.8|8|11|17|21|22|23|24)\s*<\/release>/i);
      if (m) {
        const maj = normalizeJavaMajor(m[1]);
        if (maj != null) {
          result.jdkMajor = maj;
          result.evidence.push(`pom.xml: ${m[0].replace(/\s+/g, ' ')}`);
        }
      }
      if (result.jdkMajor == null && /spring-boot-starter-parent[\s\S]{0,120}<version>\s*3\./i.test(pom)) {
        result.jdkMajor = 17;
        result.evidence.push('pom.xml: Spring Boot 3.x requires JDK >= 17');
      }
    }
  }

  if (result.jdkMajor == null) {
    for (const gFile of ['build.gradle', 'build.gradle.kts']) {
      const gText = readSafe(gFile);
      if (!gText) continue;
      const gm =
        gText.match(/JavaLanguageVersion\.of\(\s*(\d+)\s*\)/) ||
        gText.match(/JavaVersion\.VERSION_(?:1_)?(\d+)/) ||
        gText.match(/(?:sourceCompatibility|targetCompatibility|jvmToolchain)\s*[=(]\s*['"]?(?:1\.)?(\d+)/);
      if (gm) {
        const maj = normalizeJavaMajor(gm[1]);
        if (maj != null) {
          result.jdkMajor = maj;
          result.evidence.push(`${gFile}: Java ${maj}`);
          break;
        }
      }
    }
  }

  const javaVerFile = readSafe('.java-version');
  if (result.jdkMajor == null && javaVerFile) {
    const maj = normalizeJavaMajor(javaVerFile);
    if (maj != null) {
      result.jdkMajor = maj;
      result.evidence.push(`.java-version: ${javaVerFile.trim()}`);
    }
  }

  const sdkmanrc = readSafe('.sdkmanrc');
  if (result.jdkMajor == null && sdkmanrc) {
    const sm = sdkmanrc.match(/^\s*java\s*=\s*([^\r\n#]+)/m);
    if (sm) {
      const maj = normalizeJavaMajor(sm[1]);
      if (maj != null) {
        result.jdkMajor = maj;
        result.evidence.push(`.sdkmanrc: java=${sm[1].trim()}`);
      }
    }
  }

  // .tool-versions (asdf / mise polyglot pin file)
  const toolVersions = readSafe('.tool-versions');
  if (toolVersions) {
    const jm = toolVersions.match(/^\s*java\s+([^\r\n#]+)/m);
    if (result.jdkMajor == null && jm) {
      result.jdkMajor = normalizeJavaMajor(jm[1]);
      if (result.jdkMajor != null) result.evidence.push(`.tool-versions: java ${jm[1].trim()}`);
    }
    const nm = toolVersions.match(/^\s*nodejs\s+([^\r\n#]+)/m);
    if (result.nodeMajor == null && nm) {
      result.nodeMajor = normalizeNodeMajor(nm[1]);
      if (result.nodeMajor != null) result.evidence.push(`.tool-versions: nodejs ${nm[1].trim()}`);
    }
    const pm = toolVersions.match(/^\s*python\s+([^\r\n#]+)/m);
    if (!result.pythonVersion && pm) {
      result.pythonVersion = normalizeMinorVersion(pm[1], 3, 3);
      if (result.pythonVersion) result.evidence.push(`.tool-versions: python ${pm[1].trim()}`);
    }
    const gom = toolVersions.match(/^\s*golang\s+([^\r\n#]+)/m);
    if (!result.goVersion && gom) {
      result.goVersion = normalizeMinorVersion(gom[1], 1, 2);
      if (result.goVersion) result.evidence.push(`.tool-versions: golang ${gom[1].trim()}`);
    }
    const rbm = toolVersions.match(/^\s*ruby\s+([^\r\n#]+)/m);
    if (!result.rubyVersion && rbm) {
      result.rubyVersion = normalizeMinorVersion(rbm[1], 2, 4);
      if (result.rubyVersion) result.evidence.push(`.tool-versions: ruby ${rbm[1].trim()}`);
    }
  }

  // .mvn/maven.config settings extraction
  const mvnConfig = readSafe(path.join('.mvn', 'maven.config'));
  if (mvnConfig) {
    const parsedMvn = extractToolchainAndNexusFromText(mvnConfig, { sourceLabel: '.mvn/maven.config' });
    if (parsedMvn.mavenSettingsPath) result.mavenSettingsPath = parsedMvn.mavenSettingsPath;
    if (parsedMvn.extraMavenArgs.length) result.extraMavenArgs.push(...parsedMvn.extraMavenArgs);
  }

  // Node.js / npm / pnpm version pins
  for (const nf of ['.nvmrc', '.node-version']) {
    if (result.nodeMajor != null) break;
    const content = readSafe(nf);
    if (content) {
      const maj = normalizeNodeMajor(content);
      if (maj != null) {
        result.nodeMajor = maj;
        result.evidence.push(`${nf}: ${content.trim()}`);
      }
    }
  }
  if (result.nodeMajor == null) {
    const pkgJson = readSafe('package.json');
    if (pkgJson) {
      try {
        const parsed = JSON.parse(pkgJson);
        if (parsed?.volta?.node) {
          const maj = normalizeNodeMajor(parsed.volta.node);
          if (maj != null) {
            result.nodeMajor = maj;
            result.evidence.push(`package.json volta.node: ${parsed.volta.node}`);
          }
        }
        if (result.nodeMajor == null && parsed?.engines?.node) {
          const maj = normalizeNodeMajor(parsed.engines.node);
          if (maj != null) {
            result.nodeMajor = maj;
            result.evidence.push(`package.json engines.node: ${parsed.engines.node}`);
          }
        }
      } catch {
        // ignore invalid json
      }
    }
  }

  // Python version pins
  if (!result.pythonVersion) {
    const pv = readSafe('.python-version');
    if (pv) {
      result.pythonVersion = normalizeMinorVersion(pv, 3, 3);
      if (result.pythonVersion) result.evidence.push(`.python-version: ${pv.trim()}`);
    }
  }
  if (!result.pythonVersion) {
    const pyproj = readSafe('pyproject.toml');
    if (pyproj) {
      const pm = pyproj.match(/requires-python\s*=\s*["']([^"']+)["']/i);
      if (pm) {
        result.pythonVersion = normalizeMinorVersion(pm[1], 3, 3);
        if (result.pythonVersion) result.evidence.push(`pyproject.toml requires-python: ${pm[1]}`);
      }
    }
  }

  // .NET version pins (global.json + *.csproj TargetFramework)
  if (!result.dotnetVersion) {
    const gj = readSafe('global.json');
    if (gj) {
      try {
        const parsed = JSON.parse(gj);
        if (parsed?.sdk?.version) {
          result.dotnetVersion = normalizeDotnetVersion(parsed.sdk.version);
          if (result.dotnetVersion) result.evidence.push(`global.json sdk.version: ${parsed.sdk.version}`);
        }
      } catch {
        // ignore
      }
    }
  }
  if (!result.dotnetVersion) {
    try {
      const csproj = fs.readdirSync(repoDir).find((f) => f.endsWith('.csproj'));
      if (csproj) {
        const xml = readSafe(csproj) || '';
        const tfm = xml.match(/<TargetFramework(?:s)?>\s*net(\d+\.\d+)/i);
        if (tfm) {
          result.dotnetVersion = normalizeDotnetVersion(tfm[1]);
          if (result.dotnetVersion) result.evidence.push(`${csproj}: TargetFramework=net${result.dotnetVersion}`);
        }
      }
    } catch {
      // ignore
    }
  }

  // Go version pins (go.mod)
  if (!result.goVersion) {
    const goMod = readSafe('go.mod');
    if (goMod) {
      const tm = goMod.match(/^\s*toolchain\s+go(\d+\.\d+(?:\.\d+)?)/m) || goMod.match(/^\s*go\s+(\d+\.\d+)/m);
      if (tm) {
        result.goVersion = normalizeMinorVersion(tm[1], 1, 2);
        if (result.goVersion) result.evidence.push(`go.mod: go ${tm[1]}`);
      }
    }
  }

  // Rust version pins (rust-toolchain.toml / rust-toolchain / Cargo.toml rust-version)
  if (!result.rustVersion) {
    const rtToml = readSafe('rust-toolchain.toml') || readSafe('rust-toolchain');
    if (rtToml) {
      const cm = rtToml.match(/channel\s*=\s*["']([^"']+)["']/i) || rtToml.match(/^\s*([0-9]+\.[0-9]+(?:\.[0-9]+)?|stable|beta|nightly)/m);
      if (cm) {
        result.rustVersion = normalizeRustVersion(cm[1]);
        if (result.rustVersion) result.evidence.push(`rust-toolchain: ${cm[1]}`);
      }
    }
  }
  if (!result.rustVersion) {
    const cargo = readSafe('Cargo.toml');
    if (cargo) {
      const rv = cargo.match(/^\s*rust-version\s*=\s*["']([^"']+)["']/m);
      if (rv) {
        result.rustVersion = normalizeRustVersion(rv[1]);
        if (result.rustVersion) result.evidence.push(`Cargo.toml rust-version: ${rv[1]}`);
      }
    }
  }

  // Ruby version pins (.ruby-version / Gemfile)
  if (!result.rubyVersion) {
    const rv = readSafe('.ruby-version');
    if (rv) {
      result.rubyVersion = normalizeMinorVersion(rv, 2, 4);
      if (result.rubyVersion) result.evidence.push(`.ruby-version: ${rv.trim()}`);
    }
  }
  if (!result.rubyVersion) {
    const gemfile = readSafe('Gemfile');
    if (gemfile) {
      const rm = gemfile.match(/^\s*ruby\s+["']([^"']+)["']/m);
      if (rm) {
        result.rubyVersion = normalizeMinorVersion(rm[1], 2, 4);
        if (result.rubyVersion) result.evidence.push(`Gemfile: ruby ${rm[1]}`);
      }
    }
  }

  // PHP version pins (composer.json require.php)
  if (!result.phpVersion) {
    const comp = readSafe('composer.json');
    if (comp) {
      try {
        const parsed = JSON.parse(comp);
        if (parsed?.require?.php) {
          result.phpVersion = normalizeMinorVersion(parsed.require.php, 7, 9);
          if (result.phpVersion) result.evidence.push(`composer.json require.php: ${parsed.require.php}`);
        }
      } catch {
        // ignore
      }
    }
  }

  return result;
}

function parseJdkMajorFromHome(jdkHome, { existsFn = fs.existsSync, readFileFn = fs.readFileSync } = {}) {
  const releaseFile = path.join(jdkHome, 'release');
  if (existsFn(releaseFile)) {
    try {
      const text = readFileFn(releaseFile, 'utf8');
      const m = text.match(/JAVA_VERSION\s*=\s*"([^"]+)"/);
      if (m) {
        return { fullVersion: m[1], major: normalizeJavaMajor(m[1]) };
      }
    } catch {
      // fall through
    }
  }
  const base = path.basename(jdkHome);
  const nameMatch =
    base.match(/(?:jdk|java|temurin|corretto|zulu|microsoft|graalvm|openjdk)[-_.]*(?:1\.)?(8|11|17|21|22|23|24)(?:\b|[._-])/i) ||
    base.match(/^(?:1\.)?(8|11|17|21|22|23|24)(?:\.\d+)?/);
  if (nameMatch) {
    return { fullVersion: base, major: normalizeJavaMajor(nameMatch[1]) };
  }
  return { fullVersion: null, major: null };
}

/**
 * Discovers installed JDKs on the host WITHOUT spawning subprocesses (memoized for O(1) reuse across fleet).
 */
export function discoverInstalledJdks({
  env = process.env,
  platform = process.platform,
  scanDirs = null,
  explicitJdkMap = null,
  useCache = true,
  existsFn = fs.existsSync,
  readdirFn = fs.readdirSync,
  readFileFn = fs.readFileSync
} = {}) {
  const canCache = useCache && !explicitJdkMap && existsFn === fs.existsSync && readdirFn === fs.readdirSync && readFileFn === fs.readFileSync;
  const cacheKey = canCache
    ? `jdk|${platform}|${JSON.stringify(scanDirs)}|${env?.JAVA_HOME || ''}|${env?.FOSS_JAVA_HOME || ''}|${Object.keys(env || {}).filter((k) => /JDK|JAVA/i.test(k)).sort().map((k) => `${k}=${env[k]}`).join(';')}`
    : null;

  const compute = () => {
    const isWin = platform === 'win32';
    const javaExe = isWin ? 'java.exe' : 'java';
    const foundByHome = new Map();

    const registerHome = (rawHome, source, forcedMajor = null) => {
      if (!rawHome) return;
      const trimmed = String(rawHome).trim().replace(/^["']|["']$/g, '');
      if (!trimmed) return;
      const home = existsFn(path.join(trimmed, 'Contents', 'Home', 'bin', javaExe))
        ? path.join(trimmed, 'Contents', 'Home')
        : trimmed;
      const binDir = path.join(home, 'bin');
      const hasJavaBin = existsFn(path.join(binDir, javaExe));
      const parsed = parseJdkMajorFromHome(home, { existsFn, readFileFn });
      const major = forcedMajor != null ? normalizeJavaMajor(forcedMajor) : parsed.major;
      if (!hasJavaBin && forcedMajor == null) return;
      if (major == null) return;
      const key = isWin ? home.toLowerCase() : home;
      if (!foundByHome.has(key)) {
        foundByHome.set(key, {
          runtimeKind: 'jdk',
          major,
          version: String(major),
          fullVersion: parsed.fullVersion || String(major),
          home,
          binDir,
          hasBin: hasJavaBin,
          source
        });
      }
    };

    if (explicitJdkMap && typeof explicitJdkMap === 'object') {
      for (const [k, v] of Object.entries(explicitJdkMap)) {
        registerHome(v, `explicit-map:${k}`, Number(k));
      }
    }
    for (const [k, v] of Object.entries(env || {})) {
      if (!v) continue;
      const envM = k.match(/^(?:FOSS_)?(?:JDK|JAVA)_?(8|11|17|21|22|23|24)(?:_HOME)?$/i);
      if (envM) registerHome(v, `env:${k}`, Number(envM[1]));
    }
    if (env?.FOSS_JAVA_HOME) registerHome(env.FOSS_JAVA_HOME, 'env:FOSS_JAVA_HOME');
    if (env?.JAVA_HOME) registerHome(env.JAVA_HOME, 'env:JAVA_HOME');

    const homeDir = os.homedir();
    const defaultDirs = scanDirs
      ? Array.isArray(scanDirs) ? scanDirs : [scanDirs]
      : isWin
        ? [
            'C:\\Program Files\\Java',
            'C:\\Program Files\\Eclipse Adoptium',
            'C:\\Program Files\\Microsoft',
            'C:\\Program Files\\Zulu',
            'C:\\Program Files\\Amazon Corretto',
            'C:\\Program Files\\BellSoft',
            path.join(homeDir, '.jdks')
          ]
        : platform === 'darwin'
          ? ['/Library/Java/JavaVirtualMachines', path.join(homeDir, '.sdkman', 'candidates', 'java'), path.join(homeDir, '.jdks')]
          : ['/usr/lib/jvm', '/usr/java', '/opt/java', path.join(homeDir, '.sdkman', 'candidates', 'java'), path.join(homeDir, '.jdks')];

    for (const root of defaultDirs) {
      if (!root || !existsFn(root)) continue;
      try {
        const entries = readdirFn(root, { withFileTypes: true });
        for (const entry of entries) {
          const name = typeof entry === 'string' ? entry : entry.name;
          if (!name || name === 'current' || name === 'default-java') continue;
          if (typeof entry === 'object' && entry.isFile && entry.isFile()) continue;
          registerHome(path.join(root, name), `scan:${root}`);
        }
      } catch {
        // ignore unreadable directories
      }
    }

    return Array.from(foundByHome.values()).sort((a, b) => a.major - b.major || a.home.localeCompare(b.home));
  };

  return cacheKey ? getCachedRuntimeList(cacheKey, compute) : compute();
}

/**
 * Discovers installed Node.js / npm runtimes across env vars (`FOSS_NODE_20_HOME`, `NODE_22_HOME`, `NODE_HOME`),
 * nvm / nvm-windows (`NVM_DIR/versions/node`, `NVM_HOME`), Volta, fnm, asdf, and standard OS paths.
 */
export function discoverInstalledNodeRuntimes({
  env = process.env,
  platform = process.platform,
  scanDirs = null,
  explicitNodeMap = null,
  useCache = true,
  existsFn = fs.existsSync,
  readdirFn = fs.readdirSync
} = {}) {
  const canCache = useCache && !explicitNodeMap && existsFn === fs.existsSync && readdirFn === fs.readdirSync;
  const cacheKey = canCache
    ? `node|${platform}|${JSON.stringify(scanDirs)}|${env?.NODE_HOME || ''}|${env?.NVM_DIR || ''}|${env?.NVM_HOME || ''}|${Object.keys(env || {}).filter((k) => /NODE/i.test(k)).sort().map((k) => `${k}=${env[k]}`).join(';')}`
    : null;

  const compute = () => {
    const isWin = platform === 'win32';
    const nodeExe = isWin ? 'node.exe' : 'node';
    const foundByHome = new Map();

    const registerHome = (rawHome, source, forcedMajor = null) => {
      if (!rawHome) return;
      const home = String(rawHome).trim().replace(/^["']|["']$/g, '');
      if (!home) return;
      // Node on Windows (nvm-windows) puts node.exe directly in <home>; POSIX/fnm puts it in <home>/bin (or <home>/installation/bin)
      let binDir = null;
      if (existsFn(path.join(home, 'bin', nodeExe))) binDir = path.join(home, 'bin');
      else if (existsFn(path.join(home, nodeExe))) binDir = home;
      else if (existsFn(path.join(home, 'installation', 'bin', nodeExe))) binDir = path.join(home, 'installation', 'bin');
      else if (existsFn(path.join(home, 'installation', nodeExe))) binDir = path.join(home, 'installation');
      if (!binDir && forcedMajor == null) return;
      if (!binDir) binDir = isWin ? home : path.join(home, 'bin');

      const base = path.basename(home);
      const major = forcedMajor != null ? normalizeNodeMajor(forcedMajor) : normalizeNodeMajor(base);
      if (major == null) return;
      const key = isWin ? home.toLowerCase() : home;
      if (!foundByHome.has(key)) {
        foundByHome.set(key, {
          runtimeKind: 'node',
          major,
          version: String(major),
          fullVersion: base,
          home,
          binDir,
          hasBin: true,
          source
        });
      }
    };

    if (explicitNodeMap && typeof explicitNodeMap === 'object') {
      for (const [k, v] of Object.entries(explicitNodeMap)) {
        registerHome(v, `explicit-map:${k}`, Number(k));
      }
    }
    for (const [k, v] of Object.entries(env || {})) {
      if (!v) continue;
      const envM = k.match(/^(?:FOSS_)?NODE_?v?(14|16|18|20|22|23|24)(?:_HOME)?$/i);
      if (envM) registerHome(v, `env:${k}`, Number(envM[1]));
    }
    if (env?.FOSS_NODE_HOME) registerHome(env.FOSS_NODE_HOME, 'env:FOSS_NODE_HOME');
    if (env?.NODE_HOME) registerHome(env.NODE_HOME, 'env:NODE_HOME');

    const homeDir = os.homedir();
    const defaultDirs = scanDirs
      ? Array.isArray(scanDirs) ? scanDirs : [scanDirs]
      : [
          env?.NVM_DIR ? path.join(env.NVM_DIR, 'versions', 'node') : null,
          env?.NVM_HOME || null,
          path.join(homeDir, '.nvm', 'versions', 'node'),
          path.join(homeDir, '.volta', 'tools', 'image', 'node'),
          path.join(homeDir, '.fnm', 'node-versions'),
          path.join(homeDir, '.asdf', 'installs', 'nodejs'),
          '/usr/local/n/versions/node'
        ].filter(Boolean);

    for (const root of defaultDirs) {
      if (!root || !existsFn(root)) continue;
      try {
        for (const entry of readdirFn(root, { withFileTypes: true })) {
          const name = typeof entry === 'string' ? entry : entry.name;
          if (!name || (typeof entry === 'object' && entry.isFile && entry.isFile())) continue;
          registerHome(path.join(root, name), `scan:${root}`);
        }
      } catch {
        // ignore
      }
    }

    return Array.from(foundByHome.values()).sort((a, b) => a.major - b.major || a.home.localeCompare(b.home));
  };

  return cacheKey ? getCachedRuntimeList(cacheKey, compute) : compute();
}

/**
 * Discovers installed Python 3.x runtimes across env vars (`FOSS_PYTHON_3_12_HOME`, `PYTHON_311_HOME`),
 * pyenv, uv-managed pythons, asdf, and Windows/POSIX standard directories.
 */
export function discoverInstalledPythonRuntimes({
  env = process.env,
  platform = process.platform,
  scanDirs = null,
  explicitPythonMap = null,
  useCache = true,
  existsFn = fs.existsSync,
  readdirFn = fs.readdirSync
} = {}) {
  const canCache = useCache && !explicitPythonMap && existsFn === fs.existsSync && readdirFn === fs.readdirSync;
  const cacheKey = canCache
    ? `python|${platform}|${JSON.stringify(scanDirs)}|${env?.PYTHON_HOME || ''}|${Object.keys(env || {}).filter((k) => /PYTHON/i.test(k)).sort().map((k) => `${k}=${env[k]}`).join(';')}`
    : null;

  const compute = () => {
    const isWin = platform === 'win32';
    const foundByHome = new Map();

    const registerHome = (rawHome, source, forcedVer = null) => {
      if (!rawHome) return;
      const home = String(rawHome).trim().replace(/^["']|["']$/g, '');
      if (!home) return;
      let binDir = null;
      if (isWin && existsFn(path.join(home, 'python.exe'))) binDir = home;
      else if (existsFn(path.join(home, 'bin', 'python3'))) binDir = path.join(home, 'bin');
      else if (existsFn(path.join(home, 'bin', 'python'))) binDir = path.join(home, 'bin');
      else if (isWin && existsFn(path.join(home, 'Scripts', 'python.exe'))) binDir = path.join(home, 'Scripts');
      if (!binDir && !forcedVer) return;
      if (!binDir) binDir = isWin ? home : path.join(home, 'bin');

      const base = path.basename(home);
      const compactWin = base.match(/python3(\d{1,2})/i);
      const ver =
        forcedVer != null
          ? normalizeMinorVersion(forcedVer, 3, 3)
          : normalizeMinorVersion(base, 3, 3) || (compactWin ? `3.${Number(compactWin[1])}` : null);
      if (!ver) return;
      const key = isWin ? home.toLowerCase() : home;
      if (!foundByHome.has(key)) {
        foundByHome.set(key, {
          runtimeKind: 'python',
          version: ver,
          fullVersion: base,
          home,
          binDir,
          hasBin: true,
          source
        });
      }
    };

    if (explicitPythonMap && typeof explicitPythonMap === 'object') {
      for (const [k, v] of Object.entries(explicitPythonMap)) {
        registerHome(v, `explicit-map:${k}`, k);
      }
    }
    for (const [k, v] of Object.entries(env || {})) {
      if (!v) continue;
      const m = k.match(/^(?:FOSS_)?PYTHON_?(3)[_.]?(\d{1,2})(?:_HOME)?$/i);
      if (m) registerHome(v, `env:${k}`, `${m[1]}.${m[2]}`);
    }
    if (env?.FOSS_PYTHON_HOME) registerHome(env.FOSS_PYTHON_HOME, 'env:FOSS_PYTHON_HOME');
    if (env?.PYTHON_HOME) registerHome(env.PYTHON_HOME, 'env:PYTHON_HOME');

    const homeDir = os.homedir();
    const defaultDirs = scanDirs
      ? Array.isArray(scanDirs) ? scanDirs : [scanDirs]
      : [
          path.join(homeDir, '.pyenv', 'versions'),
          path.join(homeDir, '.local', 'share', 'uv', 'python'),
          path.join(homeDir, '.asdf', 'installs', 'python'),
          isWin && env?.LOCALAPPDATA ? path.join(env.LOCALAPPDATA, 'Programs', 'Python') : null
        ].filter(Boolean);

    for (const root of defaultDirs) {
      if (!root || !existsFn(root)) continue;
      try {
        for (const entry of readdirFn(root, { withFileTypes: true })) {
          const name = typeof entry === 'string' ? entry : entry.name;
          if (!name || (typeof entry === 'object' && entry.isFile && entry.isFile())) continue;
          registerHome(path.join(root, name), `scan:${root}`);
        }
      } catch {
        // ignore
      }
    }

    return Array.from(foundByHome.values()).sort((a, b) => compareRuntimeVersions(a.version, b.version));
  };

  return cacheKey ? getCachedRuntimeList(cacheKey, compute) : compute();
}

/**
 * Discovers installed .NET SDKs, Go toolchains, Ruby, and PHP runtimes cleanly via env/standard paths.
 */
export function discoverInstalledPolyglotRuntimes({
  runtimeKind,
  env = process.env,
  platform = process.platform,
  scanDirs = null,
  explicitMap = null,
  useCache = true,
  existsFn = fs.existsSync,
  readdirFn = fs.readdirSync,
  readFileFn = fs.readFileSync
} = {}) {
  if (runtimeKind === 'jdk') {
    return discoverInstalledJdks({ env, platform, scanDirs, explicitJdkMap: explicitMap, useCache, existsFn, readdirFn, readFileFn });
  }
  if (runtimeKind === 'node') {
    return discoverInstalledNodeRuntimes({ env, platform, scanDirs, explicitNodeMap: explicitMap, useCache, existsFn, readdirFn });
  }
  if (runtimeKind === 'python') {
    return discoverInstalledPythonRuntimes({ env, platform, scanDirs, explicitPythonMap: explicitMap, useCache, existsFn, readdirFn });
  }

  const isWin = platform === 'win32';
  const found = [];

  if (runtimeKind === 'dotnet') {
    const exe = isWin ? 'dotnet.exe' : 'dotnet';
    const addRoot = (rawRoot, source, forcedVer = null) => {
      if (!rawRoot) return;
      const home = String(rawRoot).trim();
      const hasExe = existsFn(path.join(home, exe));
      if (!hasExe && !forcedVer) return;
      if (forcedVer) {
        found.push({ runtimeKind: 'dotnet', version: normalizeDotnetVersion(forcedVer), fullVersion: String(forcedVer), home, binDir: home, source });
        return;
      }
      const sdkDir = path.join(home, 'sdk');
      if (existsFn(sdkDir)) {
        try {
          for (const entry of readdirFn(sdkDir, { withFileTypes: true })) {
            const name = typeof entry === 'string' ? entry : entry.name;
            const ver = normalizeDotnetVersion(name);
            if (ver) found.push({ runtimeKind: 'dotnet', version: ver, fullVersion: name, home, binDir: home, source });
          }
        } catch {
          // ignore
        }
      }
    };
    if (explicitMap) for (const [k, v] of Object.entries(explicitMap)) addRoot(v, `explicit:${k}`, k);
    for (const [k, v] of Object.entries(env || {})) {
      const m = k.match(/^(?:FOSS_)?DOTNET_?(\d+)(?:_0)?_(?:ROOT|HOME)$/i);
      if (m && v) addRoot(v, `env:${k}`, `${m[1]}.0`);
    }
    if (env?.DOTNET_ROOT) addRoot(env.DOTNET_ROOT, 'env:DOTNET_ROOT');
    for (const d of scanDirs || (isWin ? ['C:\\Program Files\\dotnet'] : ['/usr/share/dotnet', path.join(os.homedir(), '.dotnet')])) {
      addRoot(d, `scan:${d}`);
    }
    return found.sort((a, b) => compareRuntimeVersions(a.version, b.version));
  }

  if (runtimeKind === 'go') {
    const exe = isWin ? 'go.exe' : 'go';
    const addGo = (rawHome, source, forcedVer = null) => {
      if (!rawHome) return;
      const home = String(rawHome).trim();
      const binDir = path.join(home, 'bin');
      if (!existsFn(path.join(binDir, exe)) && !forcedVer) return;
      const ver = forcedVer ? normalizeMinorVersion(forcedVer, 1, 2) : normalizeMinorVersion(path.basename(home), 1, 2);
      if (ver) found.push({ runtimeKind: 'go', version: ver, fullVersion: path.basename(home), home, binDir, source });
    };
    if (explicitMap) for (const [k, v] of Object.entries(explicitMap)) addGo(v, `explicit:${k}`, k);
    for (const [k, v] of Object.entries(env || {})) {
      const m = k.match(/^(?:FOSS_)?GO_?(1)[_.]?(\d{2})(?:_(?:ROOT|HOME))?$/i);
      if (m && v) addGo(v, `env:${k}`, `${m[1]}.${m[2]}`);
    }
    if (env?.GOROOT) addGo(env.GOROOT, 'env:GOROOT');
    for (const root of scanDirs || [path.join(os.homedir(), 'sdk')]) {
      if (!root || !existsFn(root)) continue;
      try {
        for (const e of readdirFn(root, { withFileTypes: true })) {
          const name = typeof e === 'string' ? e : e.name;
          if (/^go\d/i.test(name)) addGo(path.join(root, name), `scan:${root}`);
        }
      } catch {
        // ignore
      }
    }
    return found.sort((a, b) => compareRuntimeVersions(a.version, b.version));
  }

  if (runtimeKind === 'ruby' || runtimeKind === 'php') {
    const exe = runtimeKind === 'ruby' ? (isWin ? 'ruby.exe' : 'ruby') : (isWin ? 'php.exe' : 'php');
    const envPrefix = runtimeKind.toUpperCase();
    const addGeneric = (rawHome, source, forcedVer = null) => {
      if (!rawHome) return;
      const home = String(rawHome).trim();
      const binDir = existsFn(path.join(home, 'bin', exe)) ? path.join(home, 'bin') : home;
      if (!existsFn(path.join(binDir, exe)) && !forcedVer) return;
      const ver = forcedVer || normalizeMinorVersion(path.basename(home), 2, 9);
      if (ver) found.push({ runtimeKind, version: String(ver), fullVersion: path.basename(home), home, binDir, source });
    };
    if (explicitMap) for (const [k, v] of Object.entries(explicitMap)) addGeneric(v, `explicit:${k}`, k);
    for (const [k, v] of Object.entries(env || {})) {
      const m = k.match(new RegExp(`^(?:FOSS_)?${envPrefix}_?(\\d)[_.]?(\\d)(?:_HOME)?$`, 'i'));
      if (m && v) addGeneric(v, `env:${k}`, `${m[1]}.${m[2]}`);
    }
    const defaultRoots =
      scanDirs ||
      (runtimeKind === 'ruby'
        ? [path.join(os.homedir(), '.rbenv', 'versions'), path.join(os.homedir(), '.rvm', 'rubies')]
        : []);
    for (const root of defaultRoots) {
      if (!root || !existsFn(root)) continue;
      try {
        for (const e of readdirFn(root, { withFileTypes: true })) {
          const name = typeof e === 'string' ? e : e.name;
          addGeneric(path.join(root, name), `scan:${root}`);
        }
      } catch {
        // ignore
      }
    }
    return found.sort((a, b) => compareRuntimeVersions(a.version, b.version));
  }

  return found;
}

/**
 * Unified Polyglot Runtime Selector:
 * Selects the exact (or lowest compatible higher) installed runtime for ANY ecosystem
 * (`jdk`, `node`, `python`, `dotnet`, `go`, `rust`, `ruby`, `php`) and returns a SCOPED
 * per-subprocess env overlay (`scopedEnv`) WITHOUT mutating `process.env`!
 */
export function selectBestMatchingRuntime({
  runtimeKind = 'jdk',
  requiredVersion = null,
  installedRuntimes = [],
  baseEnv = process.env,
  platform = process.platform
} = {}) {
  const pathSep = platform === 'win32' ? ';' : ':';
  const basePath = baseEnv?.PATH || baseEnv?.Path || '';

  // Rust uses `RUSTUP_TOOLCHAIN` directly — zero binary path hunting needed!
  if (runtimeKind === 'rust') {
    const ver = normalizeRustVersion(requiredVersion);
    if (!ver) {
      return { matched: false, exactMatch: false, runtimeKind: 'rust', requiredVersion: null, selectedRuntime: null, scopedEnv: {}, reason: 'No specific Rust toolchain version required.' };
    }
    return {
      matched: true,
      exactMatch: true,
      runtimeKind: 'rust',
      requiredVersion: ver,
      selectedRuntime: { runtimeKind: 'rust', version: ver, home: ver, binDir: null, source: 'rustup-toolchain' },
      scopedEnv: { RUSTUP_TOOLCHAIN: ver },
      reason: `Selected scoped Rust toolchain RUSTUP_TOOLCHAIN=${ver} (zero global rustup default mutation).`
    };
  }

  const buildScopedEnv = (rt) => {
    const envOverlay = {};
    if (rt.binDir) {
      envOverlay.PATH = basePath ? `${rt.binDir}${pathSep}${basePath}` : rt.binDir;
    }
    if (runtimeKind === 'jdk') envOverlay.JAVA_HOME = rt.home;
    else if (runtimeKind === 'node') envOverlay.NODE_HOME = rt.home;
    else if (runtimeKind === 'python') envOverlay.PYTHON_HOME = rt.home;
    else if (runtimeKind === 'dotnet') envOverlay.DOTNET_ROOT = rt.home;
    else if (runtimeKind === 'go') envOverlay.GOROOT = rt.home;
    else if (runtimeKind === 'ruby') envOverlay.RUBY_HOME = rt.home;
    else if (runtimeKind === 'php') envOverlay.PHP_HOME = rt.home;
    return envOverlay;
  };

  if (!Array.isArray(installedRuntimes) || installedRuntimes.length === 0) {
    return {
      matched: false,
      exactMatch: false,
      runtimeKind,
      requiredVersion: requiredVersion != null ? String(requiredVersion) : null,
      selectedRuntime: null,
      scopedEnv: {},
      reason: requiredVersion != null
        ? `No local ${runtimeKind} installations discovered for required version ${requiredVersion}; using host default PATH.`
        : `Using host default PATH for ${runtimeKind}.`
    };
  }

  const reqStr = requiredVersion != null ? String(requiredVersion).trim() : null;
  if (reqStr) {
    // 1. Exact version match (major match for jdk/node; major.minor match for python/dotnet/go/ruby/php)
    const exact = installedRuntimes.find((r) => {
      if (runtimeKind === 'jdk' || runtimeKind === 'node') {
        return Number(r.major ?? parseSemverParts(r.version)?.major) === Number(parseSemverParts(reqStr)?.major);
      }
      return compareRuntimeVersions(r.version, reqStr) === 0;
    });
    if (exact) {
      return {
        matched: true,
        exactMatch: true,
        runtimeKind,
        requiredVersion: reqStr,
        selectedRuntime: exact,
        scopedEnv: buildScopedEnv(exact),
        reason: `Selected exact matching ${runtimeKind} ${exact.version} (${exact.home}) via scoped per-subprocess env.`
      };
    }

    // 2. Lowest compatible newer runtime (e.g., Node 22 satisfies >=20, Python 3.12 satisfies >=3.11, JDK 21 satisfies --release 17)
    const higher = installedRuntimes.find((r) => compareRuntimeVersions(r.version, reqStr) > 0);
    if (higher) {
      return {
        matched: true,
        exactMatch: false,
        runtimeKind,
        requiredVersion: reqStr,
        selectedRuntime: higher,
        scopedEnv: buildScopedEnv(higher),
        reason: `Exact ${runtimeKind} ${reqStr} not installed; selected lowest compatible newer ${runtimeKind} ${higher.version} (${higher.home}) via scoped env.`
      };
    }
  }

  const fallback = installedRuntimes[installedRuntimes.length - 1];
  return {
    matched: Boolean(fallback),
    exactMatch: !reqStr,
    runtimeKind,
    requiredVersion: reqStr,
    selectedRuntime: fallback,
    scopedEnv: fallback ? buildScopedEnv(fallback) : {},
    reason: fallback ? `Selected fallback ${runtimeKind} ${fallback.version} (${fallback.home}).` : `No ${runtimeKind} selected.`
  };
}

/**
 * Backward-compatible JDK wrapper delegating directly to `selectBestMatchingRuntime({ runtimeKind: 'jdk' })`.
 */
export function selectBestMatchingJdkRuntime({
  requiredMajor = null,
  installedJdks = [],
  baseEnv = process.env,
  platform = process.platform
} = {}) {
  const req = normalizeJavaMajor(requiredMajor);
  const res = selectBestMatchingRuntime({
    runtimeKind: 'jdk',
    requiredVersion: req != null ? String(req) : null,
    installedRuntimes: installedJdks,
    baseEnv,
    platform
  });
  return {
    matched: res.matched,
    exactMatch: res.exactMatch,
    requiredMajor: req,
    selectedJdk: res.selectedRuntime,
    scopedEnv: res.scopedEnv,
    reason: res.reason
  };
}

/**
 * Resolves internal toolchain setup across ALL ecosystems following strict 4-tier precedence:
 *   1. Explicit User Instructions / CLI flags / `Agent.md` toolchain block
 *   2. Repository-local config files (`pom.xml`, `.nvmrc`, `package.json`, `pyproject.toml`, `global.json`, `go.mod`, etc.)
 *   3. Best-effort Internal Confluence setup guides (runtime hints, Maven settings, internal Nexus URLs)
 *   4. Host environment defaults
 */
export function resolveInternalToolchainSetup({
  repoDir = null,
  ecosystem = 'unknown',
  userInstructions = null,
  cliToolchain = null,
  sdlcContext = null,
  bomGraph = null,
  effectiveParentModel = null,
  installedJdks = null,
  installedRuntimesByKind = null,
  env = process.env,
  platform = process.platform
} = {}) {
  const runtimeKind = runtimeKindForEcosystem(ecosystem);

  // Tier 1: Explicit User Instructions / CLI / Env / Agent.md
  const userTextParts = [];
  if (typeof userInstructions === 'string' && userInstructions.trim()) userTextParts.push(userInstructions);
  if (env?.FOSS_TOOLCHAIN_INSTRUCTIONS) userTextParts.push(env.FOSS_TOOLCHAIN_INSTRUCTIONS);
  for (const note of sdlcContext?.toolchainInstructionsFromAgentMd || []) userTextParts.push(note);
  const tier1Parsed = extractToolchainAndNexusFromText(userTextParts.join('\n'), { sourceLabel: 'USER_INSTRUCTION' });

  const tier1Versions = {
    jdk: normalizeJavaMajor(cliToolchain?.jdkVersion ?? cliToolchain?.javaVersion ?? env?.FOSS_JDK_VERSION) ?? tier1Parsed.jdkMajor ?? sdlcContext?.agentToolchainHints?.jdkMajor ?? null,
    node: normalizeNodeMajor(cliToolchain?.nodeVersion ?? env?.FOSS_NODE_VERSION) ?? tier1Parsed.nodeMajor ?? sdlcContext?.agentToolchainHints?.nodeMajor ?? null,
    python: normalizeMinorVersion(cliToolchain?.pythonVersion ?? env?.FOSS_PYTHON_VERSION, 3, 3) ?? tier1Parsed.pythonVersion ?? sdlcContext?.agentToolchainHints?.pythonVersion ?? null,
    dotnet: normalizeDotnetVersion(cliToolchain?.dotnetVersion ?? env?.FOSS_DOTNET_VERSION) ?? tier1Parsed.dotnetVersion ?? sdlcContext?.agentToolchainHints?.dotnetVersion ?? null,
    go: normalizeMinorVersion(cliToolchain?.goVersion ?? env?.FOSS_GO_VERSION, 1, 2) ?? tier1Parsed.goVersion ?? sdlcContext?.agentToolchainHints?.goVersion ?? null,
    rust: normalizeRustVersion(cliToolchain?.rustVersion ?? env?.FOSS_RUST_VERSION) ?? tier1Parsed.rustVersion ?? sdlcContext?.agentToolchainHints?.rustVersion ?? null,
    ruby: normalizeMinorVersion(cliToolchain?.rubyVersion ?? env?.FOSS_RUBY_VERSION, 2, 4) ?? tier1Parsed.rubyVersion ?? sdlcContext?.agentToolchainHints?.rubyVersion ?? null,
    php: normalizeMinorVersion(cliToolchain?.phpVersion ?? env?.FOSS_PHP_VERSION, 7, 9) ?? tier1Parsed.phpVersion ?? sdlcContext?.agentToolchainHints?.phpVersion ?? null
  };
  const tier1Homes = {
    jdk: cliToolchain?.javaHome || env?.FOSS_JAVA_HOME || tier1Parsed.javaHome || sdlcContext?.agentToolchainHints?.javaHome || null,
    node: cliToolchain?.nodeHome || env?.FOSS_NODE_HOME || tier1Parsed.nodeHome || sdlcContext?.agentToolchainHints?.nodeHome || null,
    python: cliToolchain?.pythonHome || env?.FOSS_PYTHON_HOME || tier1Parsed.pythonHome || sdlcContext?.agentToolchainHints?.pythonHome || null,
    dotnet: cliToolchain?.dotnetRoot || env?.FOSS_DOTNET_ROOT || tier1Parsed.dotnetRoot || sdlcContext?.agentToolchainHints?.dotnetRoot || null,
    go: cliToolchain?.goRoot || env?.FOSS_GOROOT || tier1Parsed.goRoot || sdlcContext?.agentToolchainHints?.goRoot || null
  };

  const tier1Settings = cliToolchain?.mavenSettingsPath || env?.FOSS_M2_SETTINGS_XML || tier1Parsed.mavenSettingsPath || sdlcContext?.agentToolchainHints?.mavenSettingsPath || null;
  const tier1BuildCmd = cliToolchain?.buildCommand || tier1Parsed.customBuildCommand || sdlcContext?.agentToolchainHints?.customBuildCommand || null;
  const tier1NexusUrls = Array.from(
    new Set(
      [
        ...(Array.isArray(cliToolchain?.nexusUrls) ? cliToolchain.nexusUrls : []),
        ...tier1Parsed.nexusUrls,
        ...(sdlcContext?.agentNexusUrls || [])
      ].filter((u) => u && !isPublicRegistryUrl(u))
    )
  );

  // Tier 2: Repository-local manifests & version pin files
  const tier2Repo = detectRepoConfigRuntime({ repoDir, ecosystem, bomGraph, effectiveParentModel });
  const tier2Versions = {
    jdk: tier2Repo.jdkMajor,
    node: tier2Repo.nodeMajor,
    python: tier2Repo.pythonVersion,
    dotnet: tier2Repo.dotnetVersion,
    go: tier2Repo.goVersion,
    rust: tier2Repo.rustVersion,
    ruby: tier2Repo.rubyVersion,
    php: tier2Repo.phpVersion
  };

  // Tier 3: Best-effort Internal Confluence Setup Guides
  const cHints = sdlcContext?.confluenceToolchainHints || {};
  const tier3Versions = {
    jdk: cHints.jdkMajor ?? null,
    node: cHints.nodeMajor ?? null,
    python: cHints.pythonVersion ?? null,
    dotnet: cHints.dotnetVersion ?? null,
    go: cHints.goVersion ?? null,
    rust: cHints.rustVersion ?? null,
    ruby: cHints.rubyVersion ?? null,
    php: cHints.phpVersion ?? null
  };
  const tier3Confluence = {
    mavenSettingsPath: cHints.mavenSettingsPath ?? null,
    extraMavenArgs: cHints.extraMavenArgs || [],
    customBuildCommand: cHints.customBuildCommand ?? null,
    nexusUrls: (sdlcContext?.confluenceNexusUrls || []).filter((u) => u && !isPublicRegistryUrl(u))
  };

  const pickByPrecedence = (kind) => {
    if (tier1Versions[kind] != null) return { value: tier1Versions[kind], source: 'USER_INSTRUCTION' };
    if (tier2Versions[kind] != null) return { value: tier2Versions[kind], source: 'REPO_CONFIG' };
    if (tier3Versions[kind] != null) return { value: tier3Versions[kind], source: 'CONFLUENCE_SETUP_GUIDE' };
    return { value: null, source: 'HOST_DEFAULT' };
  };

  const jdkPick = pickByPrecedence('jdk');
  const nodePick = pickByPrecedence('node');
  const pythonPick = pickByPrecedence('python');
  const dotnetPick = pickByPrecedence('dotnet');
  const goPick = pickByPrecedence('go');
  const rustPick = pickByPrecedence('rust');
  const rubyPick = pickByPrecedence('ruby');
  const phpPick = pickByPrecedence('php');

  const activeKind = runtimeKind !== 'generic' ? runtimeKind : jdkPick.value != null ? 'jdk' : nodePick.value != null ? 'node' : 'generic';
  const activePick = activeKind !== 'generic' ? pickByPrecedence(activeKind) : { value: null, source: 'HOST_DEFAULT' };
  const activeUserHome = tier1Homes[activeKind] || null;

  let mavenSettingsPath = null;
  let mavenSettingsSource = 'HOST_DEFAULT';
  if (tier1Settings) {
    mavenSettingsPath = tier1Settings;
    mavenSettingsSource = 'USER_INSTRUCTION';
  } else if (tier2Repo.mavenSettingsPath) {
    mavenSettingsPath = tier2Repo.mavenSettingsPath;
    mavenSettingsSource = 'REPO_CONFIG';
  } else if (tier3Confluence.mavenSettingsPath) {
    mavenSettingsPath = tier3Confluence.mavenSettingsPath;
    mavenSettingsSource = 'CONFLUENCE_SETUP_GUIDE';
  }

  const extraMavenArgs = Array.from(
    new Set([
      ...(Array.isArray(cliToolchain?.extraMavenArgs) ? cliToolchain.extraMavenArgs : []),
      ...tier1Parsed.extraMavenArgs,
      ...tier2Repo.extraMavenArgs,
      ...tier3Confluence.extraMavenArgs
    ])
  );
  if (mavenSettingsPath && !extraMavenArgs.some((a) => a === '-s' || a.startsWith('--settings'))) {
    extraMavenArgs.push('-s', mavenSettingsPath);
  }

  // Never treat a single Nexus source as the whole picture during setup:
  // Merge ALL internal Nexus/Artifactory URLs across Tier 1 (User/CLI/Agent.md) + Tier 2 (Repo Configs)
  // + Tier 3 (Confluence Setup Guides) + Tier 4 (Host Env / Maven settings.xml)!
  const tier2RepoNexusUrls = repoDir
    ? discoverInternalRegistryUrls({
        repoDir,
        m2SettingsPath: mavenSettingsPath && fs.existsSync(mavenSettingsPath) ? mavenSettingsPath : null,
        env: {}
      })
    : [];
  const tier4EnvNexusUrls = parseNexusUrls({ env }).filter((u) => u && !isPublicRegistryUrl(u));
  const mergedNexusUrls = Array.from(
    new Set([...tier1NexusUrls, ...tier2RepoNexusUrls, ...tier3Confluence.nexusUrls, ...tier4EnvNexusUrls])
  );

  // Discover & select scoped runtime environment for the active ecosystem (JDK, Node, Python, .NET, Go, Rust, Ruby, PHP)
  const suppliedList =
    installedRuntimesByKind?.[activeKind] ||
    (activeKind === 'jdk' ? installedJdks : null);
  const discoveredForActive =
    activeKind === 'generic' || activeKind === 'rust'
      ? []
      : suppliedList || discoverInstalledPolyglotRuntimes({ runtimeKind: activeKind, env, platform });

  const pathSep = platform === 'win32' ? ';' : ':';
  const basePath = env?.PATH || env?.Path || '';
  let runtimeSelection = {
    matched: false,
    exactMatch: false,
    runtimeKind: activeKind,
    requiredVersion: activePick.value != null ? String(activePick.value) : null,
    selectedRuntime: null,
    scopedEnv: {},
    reason: 'Using host default environment.'
  };

  if (activeUserHome && activeKind !== 'generic' && activeKind !== 'rust') {
    const binDir =
      activeKind === 'node' && platform === 'win32' && !fs.existsSync(path.join(activeUserHome, 'bin', 'node.exe'))
        ? activeUserHome
        : activeKind === 'dotnet'
          ? activeUserHome
          : path.join(activeUserHome, 'bin');
    const envVarName =
      activeKind === 'jdk'
        ? 'JAVA_HOME'
        : activeKind === 'node'
          ? 'NODE_HOME'
          : activeKind === 'python'
            ? 'PYTHON_HOME'
            : activeKind === 'dotnet'
              ? 'DOTNET_ROOT'
              : activeKind === 'go'
                ? 'GOROOT'
                : `${activeKind.toUpperCase()}_HOME`;
    runtimeSelection = {
      matched: true,
      exactMatch: true,
      runtimeKind: activeKind,
      requiredVersion: activePick.value != null ? String(activePick.value) : null,
      selectedRuntime: { runtimeKind: activeKind, version: activePick.value != null ? String(activePick.value) : 'custom', home: activeUserHome, binDir, source: 'USER_INSTRUCTION' },
      scopedEnv: {
        [envVarName]: activeUserHome,
        PATH: basePath ? `${binDir}${pathSep}${basePath}` : binDir
      },
      reason: `Applied explicit user-specified ${envVarName} (${activeUserHome}) per Tier-1 USER_INSTRUCTION precedence.`
    };
  } else if (activeKind !== 'generic') {
    runtimeSelection = selectBestMatchingRuntime({
      runtimeKind: activeKind,
      requiredVersion: activePick.value,
      installedRuntimes: discoveredForActive,
      baseEnv: env,
      platform
    });
  }

  const customBuildCommand = tier1BuildCmd || tier3Confluence.customBuildCommand || null;
  const customBuildCommandSource = tier1BuildCmd
    ? 'USER_INSTRUCTION'
    : tier3Confluence.customBuildCommand
      ? 'CONFLUENCE_SETUP_GUIDE'
      : 'HOST_DEFAULT';

  return {
    precedenceOrder: SETUP_PRECEDENCE_ORDER,
    ecosystem,
    runtimeKind: activeKind,
    resolvedSource:
      activePick.source !== 'HOST_DEFAULT'
        ? activePick.source
        : mavenSettingsSource !== 'HOST_DEFAULT'
          ? mavenSettingsSource
          : mergedNexusUrls.length > 0
            ? tier1NexusUrls.length > 0
              ? 'USER_INSTRUCTION'
              : tier2RepoNexusUrls.length > 0
                ? 'REPO_CONFIG'
                : tier3Confluence.nexusUrls.length > 0
                  ? 'CONFLUENCE_SETUP_GUIDE'
                  : 'HOST_DEFAULT'
            : 'HOST_DEFAULT',
    runtime: {
      kind: activeKind,
      requiredVersion: activePick.value != null ? String(activePick.value) : null,
      precedenceSource: activePick.source,
      selectedRuntime: runtimeSelection.selectedRuntime,
      selectionReason: runtimeSelection.reason,
      jdkMajor: jdkPick.value,
      jdkPrecedenceSource: jdkPick.source,
      selectedJdk: activeKind === 'jdk' ? runtimeSelection.selectedRuntime : null,
      jdkSelectionReason: activeKind === 'jdk' ? runtimeSelection.reason : null,
      installedJdkMajors: activeKind === 'jdk' ? discoveredForActive.map((j) => j.major) : [],
      nodeMajor: nodePick.value,
      nodePrecedenceSource: nodePick.source,
      pythonVersion: pythonPick.value,
      pythonPrecedenceSource: pythonPick.source,
      dotnetVersion: dotnetPick.value,
      goVersion: goPick.value,
      rustVersion: rustPick.value,
      rubyVersion: rubyPick.value,
      phpVersion: phpPick.value
    },
    scopedEnv: runtimeSelection.scopedEnv,
    mavenSettingsPath,
    mavenSettingsSource,
    extraMavenArgs,
    customBuildCommand,
    customBuildCommandSource,
    nexusUrls: mergedNexusUrls,
    nexusSourcesByTier: {
      userInstruction: tier1NexusUrls,
      repoConfig: tier2RepoNexusUrls,
      confluenceSetupGuide: tier3Confluence.nexusUrls,
      hostEnv: tier4EnvNexusUrls
    },
    confluenceSetupGuidesUsed: Boolean(
      Object.values(tier3Versions).some((v) => v != null) ||
        tier3Confluence.mavenSettingsPath ||
        tier3Confluence.nexusUrls.length > 0 ||
        tier3Confluence.customBuildCommand
    ),
    repoEvidence: tier2Repo.evidence
  };
}

// Fast-path pre-filter regex so normal passing/compile-error logs short-circuit in < 0.01ms!
const FAST_RUNTIME_MISMATCH_HINT_RE =
  /class file|target release|source release|release version|requires\s+Java|engine\s+"?node|EBADENGINE|Unsupported\s+engine|requires\s+Node|using\s+Node\.js|requires\s+(?:a\s+different\s+)?Python|Python\s+3\.\d+|NETSDK1045|specified\s+SDK\s+version|requires\s+go\s|requires\s+rustc|rustc\s+1\.\d+.*not\s+supported|Gemfile\s+specified|requires\s+Ruby|php\s+version|requires\s+php/i;

/**
 * Deterministic Polyglot Runtime-Mismatch Classifier for build logs:
 * Detects JDK, Node.js/npm/pnpm/yarn, Python, .NET, Go, Rust, Ruby, and PHP runtime version mismatches
 * so the harness can immediately execute `PIVOT_SWITCH_BUILD_RUNTIME` at 0 LLM tokens!
 */
export function detectRuntimeMismatchFromBuildLog(logText) {
  const text = String(logText || '');
  if (!text || !FAST_RUNTIME_MISMATCH_HINT_RE.test(text)) {
    return { mismatched: false, runtimeKind: null, requiredMajor: null, requiredVersion: null, detectedCurrentMajor: null, matchedSignal: null };
  }

  // 1. Java / JDK bytecode & compiler release mismatches
  const wrongVer = text.match(/class file has wrong version\s+(\d+)\.\d+,\s*should be\s+(\d+)\.\d+/i);
  if (wrongVer) {
    const reqClassVer = Number(wrongVer[1]);
    const curClassVer = Number(wrongVer[2]);
    const requiredMajor = CLASSFILE_MAJOR_TO_JDK[reqClassVer] || Math.max(8, reqClassVer - 44);
    const detectedCurrentMajor = CLASSFILE_MAJOR_TO_JDK[curClassVer] || Math.max(8, curClassVer - 44);
    return {
      mismatched: true,
      runtimeKind: 'jdk',
      requiredMajor,
      requiredVersion: String(requiredMajor),
      detectedCurrentMajor,
      matchedSignal: wrongVer[0],
      recommendedAction: `Switch scoped per-subprocess JAVA_HOME from JDK ${detectedCurrentMajor} to JDK ${requiredMajor}.`
    };
  }

  const unsup = text.match(/class file version\s+(\d+)\.\d+[^.\n]*recognizes class file versions up to\s+(\d+)\.\d+/i);
  if (unsup) {
    const reqClassVer = Number(unsup[1]);
    const curClassVer = Number(unsup[2]);
    const requiredMajor = CLASSFILE_MAJOR_TO_JDK[reqClassVer] || Math.max(8, reqClassVer - 44);
    const detectedCurrentMajor = CLASSFILE_MAJOR_TO_JDK[curClassVer] || Math.max(8, curClassVer - 44);
    return {
      mismatched: true,
      runtimeKind: 'jdk',
      requiredMajor,
      requiredVersion: String(requiredMajor),
      detectedCurrentMajor,
      matchedSignal: unsup[0],
      recommendedAction: `Switch scoped per-subprocess JAVA_HOME from JDK ${detectedCurrentMajor} to JDK ${requiredMajor}.`
    };
  }

  const relErr =
    text.match(/(?:invalid\s+(?:target|source)\s+release|release\s+version)\s*:?\s*(?:1\.)?(8|11|17|21|22|23|24)(?:\s+not\s+supported)?/i) ||
    text.match(/Fatal error compiling:\s*invalid flag:\s*--release\s*(17|21)/i) ||
    text.match(/requires\s+Java\s+(11|17|21)\s+or\s+later/i);
  if (relErr) {
    const requiredMajor = normalizeJavaMajor(relErr[1]);
    return {
      mismatched: true,
      runtimeKind: 'jdk',
      requiredMajor,
      requiredVersion: String(requiredMajor),
      detectedCurrentMajor: null,
      matchedSignal: relErr[0],
      recommendedAction: `Switch scoped per-subprocess JAVA_HOME to JDK ${requiredMajor}.`
    };
  }

  // 2. Node.js / npm / pnpm / yarn engine mismatches
  const nodeMismatch =
    text.match(/The engine "node" is incompatible[^\n]*Expected version[^\d]*(\d{2})/i) ||
    text.match(/EBADENGINE[^\n]*wanted:\s*\{[^}]*node["']?\s*:\s*["'][^"'\d]*(\d{2})/i) ||
    text.match(/Unsupported engine[^\n]*node[^\d]*(\d{2})/i) ||
    text.match(/requires\s+Node(?:\.js)?\s*(?:version\s*)?(?:>=|\^|~|v)?\s*(\d{2})/i) ||
    text.match(/You are using Node\.js\s+\d+[^\n]*requires\s+Node\.js\s*(?:v|>=)?(\d{2})/i);
  if (nodeMismatch) {
    const requiredMajor = normalizeNodeMajor(nodeMismatch[1]);
    return {
      mismatched: true,
      runtimeKind: 'node',
      requiredMajor,
      requiredVersion: String(requiredMajor),
      detectedCurrentMajor: null,
      matchedSignal: nodeMismatch[0],
      recommendedAction: `Switch scoped per-subprocess NODE_HOME/PATH to Node.js v${requiredMajor}.`
    };
  }

  // 3. Python / pip / uv / pytest runtime mismatches
  const pyMismatch =
    text.match(/requires\s+a\s+different\s+Python:[^\n]*not\s+in\s+['"][^'"]*?(3\.\d+)/i) ||
    text.match(/requires\s+Python\s*(?:>=|~=|==)?\s*(3\.\d+)/i) ||
    text.match(/Python\s+(3\.\d+)\s+(?:or\s+(?:higher|later|newer))\s+is\s+required/i);
  if (pyMismatch) {
    const reqVer = normalizeMinorVersion(pyMismatch[1], 3, 3);
    return {
      mismatched: true,
      runtimeKind: 'python',
      requiredMajor: 3,
      requiredVersion: reqVer,
      detectedCurrentMajor: null,
      matchedSignal: pyMismatch[0],
      recommendedAction: `Switch scoped per-subprocess PYTHON_HOME/PATH to Python ${reqVer}.`
    };
  }

  // 4. .NET SDK mismatches
  const dotnetMismatch =
    text.match(/NETSDK1045[^\n]*targeting\s+\.NET\s+(\d+\.\d+)/i) ||
    text.match(/The specified SDK version\s+\[?(\d+\.\d+)(?:\.\d+)?\]?\s+was not found/i);
  if (dotnetMismatch) {
    const reqVer = normalizeDotnetVersion(dotnetMismatch[1]);
    return {
      mismatched: true,
      runtimeKind: 'dotnet',
      requiredMajor: parseSemverParts(reqVer)?.major ?? null,
      requiredVersion: reqVer,
      detectedCurrentMajor: null,
      matchedSignal: dotnetMismatch[0],
      recommendedAction: `Switch scoped per-subprocess DOTNET_ROOT/PATH to .NET SDK ${reqVer}.`
    };
  }

  // 5. Go toolchain mismatches
  const goMismatch =
    text.match(/(?:module|go\.mod)\s+requires\s+[Gg]o\s*(?:>=)?\s*(1\.\d+)/i) ||
    text.match(/requires\s+go\s*>=\s*(1\.\d+)/i);
  if (goMismatch) {
    const reqVer = normalizeMinorVersion(goMismatch[1], 1, 2);
    return {
      mismatched: true,
      runtimeKind: 'go',
      requiredMajor: 1,
      requiredVersion: reqVer,
      detectedCurrentMajor: null,
      matchedSignal: goMismatch[0],
      recommendedAction: `Switch scoped per-subprocess GOROOT/PATH to Go ${reqVer}.`
    };
  }

  // 6. Rust toolchain mismatches
  const rustMismatch =
    text.match(/requires\s+rustc\s+(1\.\d+(?:\.\d+)?)/i) ||
    text.match(/rustc\s+1\.\d+[^\n]*not\s+supported[^\n]*requires\s+(1\.\d+(?:\.\d+)?)/i);
  if (rustMismatch) {
    const reqVer = normalizeRustVersion(rustMismatch[1]);
    return {
      mismatched: true,
      runtimeKind: 'rust',
      requiredMajor: 1,
      requiredVersion: reqVer,
      detectedCurrentMajor: null,
      matchedSignal: rustMismatch[0],
      recommendedAction: `Switch scoped per-subprocess RUSTUP_TOOLCHAIN=${reqVer}.`
    };
  }

  // 7. Ruby / PHP runtime mismatches
  const rubyMismatch =
    text.match(/Your Ruby version is\s+[\d.]+,\s*but your Gemfile specified\s+([\d.]+)/i) ||
    text.match(/requires\s+Ruby\s+version\s*(?:>=|~>)?\s*(\d+\.\d+)/i);
  if (rubyMismatch) {
    const reqVer = normalizeMinorVersion(rubyMismatch[1], 2, 4);
    return {
      mismatched: true,
      runtimeKind: 'ruby',
      requiredMajor: parseSemverParts(reqVer)?.major ?? null,
      requiredVersion: reqVer,
      detectedCurrentMajor: null,
      matchedSignal: rubyMismatch[0],
      recommendedAction: `Switch scoped per-subprocess RUBY_HOME/PATH to Ruby ${reqVer}.`
    };
  }

  const phpMismatch =
    text.match(/your\s+php\s+version\s*\([^)]+\)\s*does\s+not\s+satisfy[^\n]*?(\d+\.\d+)/i) ||
    text.match(/requires\s+php\s*(?:>=|\^)?\s*(\d+\.\d+)/i);
  if (phpMismatch) {
    const reqVer = normalizeMinorVersion(phpMismatch[1], 7, 9);
    return {
      mismatched: true,
      runtimeKind: 'php',
      requiredMajor: parseSemverParts(reqVer)?.major ?? null,
      requiredVersion: reqVer,
      detectedCurrentMajor: null,
      matchedSignal: phpMismatch[0],
      recommendedAction: `Switch scoped per-subprocess PHP_HOME/PATH to PHP ${reqVer}.`
    };
  }

  return { mismatched: false, runtimeKind: null, requiredMajor: null, requiredVersion: null, detectedCurrentMajor: null, matchedSignal: null };
}
