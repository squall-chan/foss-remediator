import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

/**
 * Bounded LRU Map (drop-in `Map` replacement) preventing unbounded heap growth across 400+ repo
 * portfolio runs for shared advisory, Nexus, IQ, Confluence, and parent-discovery caches.
 */
export class BoundedLruMap extends Map {
  constructor(maxEntries = 2000) {
    super();
    this.maxEntries = Math.max(16, Number(maxEntries) || 2000);
  }
  get(key) {
    if (!super.has(key)) return undefined;
    const val = super.get(key);
    super.delete(key);
    super.set(key, val);
    return val;
  }
  set(key, val) {
    if (super.has(key)) super.delete(key);
    super.set(key, val);
    if (this.size > this.maxEntries) {
      const oldest = this.keys().next().value;
      if (oldest !== undefined) super.delete(oldest);
    }
    return this;
  }
}

const IN_FLIGHT_BY_CACHE = new WeakMap();
const DEFAULT_IN_FLIGHT = new Map();

function getInFlightMap(cache) {
  if (!cache || typeof cache !== 'object') return DEFAULT_IN_FLIGHT;
  let m = IN_FLIGHT_BY_CACHE.get(cache);
  if (!m) {
    m = new Map();
    IN_FLIGHT_BY_CACHE.set(cache, m);
  }
  return m;
}

/**
 * Single-Flight Promise Coalescing (prevents thundering-herd cache stampedes):
 * If N parallel workers request `key` simultaneously before the first response resolves,
 * all N share the exact same in-flight Promise and trigger only 1 outbound network call.
 */
export async function withSingleFlight(cache, key, producerFn) {
  if (cache && typeof cache.has === 'function' && cache.has(key)) {
    return cache.get(key);
  }
  const inFlight = getInFlightMap(cache);
  if (inFlight.has(key)) {
    return inFlight.get(key);
  }
  const p = Promise.resolve()
    .then(() => producerFn())
    .then((val) => {
      if (cache && typeof cache.set === 'function') {
        cache.set(key, val);
      }
      return val;
    });
  inFlight.set(key, p);
  try {
    return await p;
  } finally {
    inFlight.delete(key);
  }
}

function safeFileSlug(key) {
  const cleaned = String(key || 'entry').replace(/[^a-zA-Z0-9._-]+/g, '_').slice(0, 96);
  const suffix = crypto.createHash('sha1').update(String(key || '')).digest('hex').slice(0, 8);
  return `${cleaned}__${suffix}.json`;
}

const _ensuredDirs = new Set();
const MAX_ENSURED_DIRS = 2000;

/**
 * Concurrency-safe atomic write using a unique PID+nonce temp file + rename.
 * Eliminates partial/corrupt JSON writes and Windows EBUSY collisions when parallel
 * workers simultaneously update shared cache or playbook files.
 */
export function atomicWriteFileSync(filePath, content) {
  const dir = path.dirname(filePath);
  if (!_ensuredDirs.has(dir) || !fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
    if (_ensuredDirs.size >= MAX_ENSURED_DIRS) _ensuredDirs.clear();
    _ensuredDirs.add(dir);
  }
  const nonce = crypto.randomBytes(4).toString('hex');
  const tmpPath = `${filePath}.${process.pid}.${nonce}.tmp`;
  fs.writeFileSync(tmpPath, content, 'utf8');
  try {
    fs.renameSync(tmpPath, filePath);
  } catch {
    // Fallback if another worker renamed concurrently on Windows
    try {
      fs.copyFileSync(tmpPath, filePath);
    } finally {
      try {
        fs.unlinkSync(tmpPath);
      } catch {
        // ignore
      }
    }
  }
}

/**
 * Reads a TTL-bounded persistent disk cache entry (returning null on miss or expiration).
 */
export function readTtlDiskCache(cacheDir, namespace, key, { ttlMs = 24 * 60 * 60 * 1000, now = Date.now() } = {}) {
  if (!cacheDir) return null;
  const filePath = path.join(path.resolve(cacheDir), namespace, safeFileSlug(key));
  if (!fs.existsSync(filePath)) return null;
  try {
    const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8'));
    if (!parsed || typeof parsed !== 'object') return null;
    const effectiveTtl = parsed.ttlMs ?? ttlMs;
    if (effectiveTtl > 0 && parsed.cachedAt && now - parsed.cachedAt > effectiveTtl) {
      return null;
    }
    return parsed.value ?? null;
  } catch {
    return null;
  }
}

/**
 * Writes a TTL-bounded persistent disk cache entry atomically (fault-tolerant on read-only FS).
 */
export function writeTtlDiskCache(cacheDir, namespace, key, value, { ttlMs = 24 * 60 * 60 * 1000, now = Date.now() } = {}) {
  if (!cacheDir) return false;
  try {
    const dir = path.join(path.resolve(cacheDir), namespace);
    const filePath = path.join(dir, safeFileSlug(key));
    atomicWriteFileSync(filePath, JSON.stringify({ key, cachedAt: now, ttlMs, value }));
    return true;
  } catch {
    return false;
  }
}

/**
 * Computes a deterministic Content-Addressable Storage (CAS) key for an application remediation run
 * so recurring/scheduled portfolio runs skip unchanged repos in < 5ms.
 */
export function computeAppCasKey({
  repoUrl,
  commitSha = null,
  manifestHash = null,
  rows = [],
  minEolMonths = 3,
  applyQuickWins = true,
  verifyBuild = false,
  preferMinorOverVex = false,
  nexusSignature = ''
}) {
  const cveSig = (rows || [])
    .map((r) => `${String(r.cveId || '').toUpperCase()}:${r.packageKey || ''}:${r.installedVersion || ''}:${r.severity || ''}`)
    .sort()
    .join('|');
  const payload = JSON.stringify({
    v: 1,
    repoUrl: String(repoUrl || ''),
    commitSha: commitSha || manifestHash || 'unknown',
    cveSig,
    minEolMonths,
    applyQuickWins: Boolean(applyQuickWins),
    verifyBuild: Boolean(verifyBuild),
    preferMinorOverVex: Boolean(preferMinorOverVex),
    nexusSignature: String(nexusSignature || '')
  });
  return crypto.createHash('sha256').update(payload).digest('hex');
}

export function loadCasAppResult(outDir, casKey) {
  if (!outDir || !casKey) return null;
  const casFile = path.join(path.resolve(outDir), 'cas-cache', `${casKey}.json`);
  if (!fs.existsSync(casFile)) return null;
  try {
    const entry = JSON.parse(fs.readFileSync(casFile, 'utf8'));
    if (!entry?.result || entry.result.status !== 'COMPLETED') return null;
    // Verify referenced review report still exists on disk before honoring CAS hit
    if (entry.result.reviewReportPath && !fs.existsSync(entry.result.reviewReportPath)) {
      return null;
    }
    return { ...entry.result, casCacheHit: true, casKey };
  } catch {
    return null;
  }
}

export function saveCasAppResult(outDir, casKey, result) {
  if (!outDir || !casKey || result?.status !== 'COMPLETED') return false;
  try {
    const dir = path.join(path.resolve(outDir), 'cas-cache');
    const casFile = path.join(dir, `${casKey}.json`);
    atomicWriteFileSync(
      casFile,
      JSON.stringify({ casKey, cachedAt: new Date().toISOString(), result }, null, 2) + '\n'
    );
    return true;
  } catch {
    return false;
  }
}

/**
 * Shared-CVE Migration Playbook Memoization:
 * Keyed by (ecosystem, packageKey, fromMajor -> toMajor) so App #2..#N in a portfolio
 * reuse verified Track D / Track E recipes, mock-isolated test templates, and optional
 * deterministic AST codemod hints (OpenRewrite / jscodeshift / LibCST) instead of repeating
 * LLM exploration tokens.
 */
export function buildPlaybookKey({ ecosystem, packageKey, installedVersion, targetVersion }) {
  const fromMajor = String(installedVersion || '0').split('.')[0] || '0';
  const toMajor = targetVersion ? String(targetVersion).split('.')[0] : 'no-fix';
  return `${String(ecosystem || 'generic').toLowerCase()}__${String(packageKey || 'unknown').toLowerCase()}__${fromMajor}-to-${toMajor}`;
}

export function suggestZeroTokenCodemod({ ecosystem, packageKey, installedVersion, targetVersion }) {
  const eco = String(ecosystem || '').toLowerCase();
  const pkg = String(packageKey || '').toLowerCase();
  const fromMajor = Number.parseInt(String(installedVersion || '0').split('.')[0], 10);
  const toMajor = Number.parseInt(String(targetVersion || '0').split('.')[0], 10);

  if (eco.startsWith('java')) {
    if (pkg.includes('spring-boot') && fromMajor < 3 && toMajor >= 3) {
      return {
        tool: 'OpenRewrite',
        recipe: 'org.openrewrite.java.spring.boot3.UpgradeSpringBoot_3_3',
        command: 'mvn -U org.openrewrite.maven:rewrite-maven-plugin:run -Drewrite.recipeArtifactCoordinates=org.openrewrite.recipe:rewrite-spring:LATEST -Drewrite.activeRecipes=org.openrewrite.java.spring.boot3.UpgradeSpringBoot_3_3'
      };
    }
    if (pkg.includes('snakeyaml') && fromMajor < 2 && toMajor >= 2) {
      return {
        tool: 'OpenRewrite / Structural AST',
        recipe: 'org.openrewrite.java.security.UseSafeConstructorForSnakeYaml',
        command: 'Replace `new Constructor(MyClass.class)` -> `new Constructor(MyClass.class, new LoaderOptions())` and `new SafeConstructor()` -> `new SafeConstructor(new LoaderOptions())`'
      };
    }
    if (pkg.includes('jackson') || pkg.includes('javax.')) {
      return {
        tool: 'OpenRewrite',
        recipe: 'org.openrewrite.java.migrate.jakarta.JavaxMigrationToJakarta',
        command: 'mvn -U org.openrewrite.maven:rewrite-maven-plugin:run -Drewrite.activeRecipes=org.openrewrite.java.migrate.jakarta.JavaxMigrationToJakarta'
      };
    }
  }
  if (eco.startsWith('node')) {
    return {
      tool: 'jscodeshift / ts-morph',
      recipe: `codemod-${pkg.replace(/[^a-z0-9]+/g, '-')}-${fromMajor}-to-${toMajor || 'next'}`,
      command: `npx jscodeshift -t <recipe.js> src/ (apply deterministic AST call-site transform before waking LLM)`
    };
  }
  if (eco.startsWith('python')) {
    return {
      tool: 'LibCST / Bowler',
      recipe: `libcst-${pkg.replace(/[^a-z0-9]+/g, '-')}-${fromMajor}-to-${toMajor || 'next'}`,
      command: `python -m libcst.tool codemod <module.Transform> . (deterministic Python CST refactor before LLM fallback)`
    };
  }
  return null;
}

export function loadMigrationPlaybook(playbookDir, key) {
  if (!playbookDir || !key) return null;
  const slug = key.replace(/[^a-zA-Z0-9._-]+/g, '_');
  const filePath = path.join(path.resolve(playbookDir), `${slug}.json`);
  if (!fs.existsSync(filePath)) return null;
  try {
    return JSON.parse(fs.readFileSync(filePath, 'utf8'));
  } catch {
    return null;
  }
}

export function saveMigrationPlaybook(playbookDir, key, playbook) {
  if (!playbookDir || !key || !playbook) return null;
  try {
    const dir = path.resolve(playbookDir);
    fs.mkdirSync(dir, { recursive: true });
    const slug = key.replace(/[^a-zA-Z0-9._-]+/g, '_');
    const jsonPath = path.join(dir, `${slug}.json`);
    const mdPath = path.join(dir, `${slug}.md`);
    const payload = { key, updatedAt: new Date().toISOString(), ...playbook };
    atomicWriteFileSync(jsonPath, JSON.stringify(payload, null, 2) + '\n');

    const mdLines = [
      `# Shared Migration Playbook — \`${playbook.packageKey}\` (${playbook.installedVersion} -> ${playbook.targetVersion || 'No Upstream Fix'})`,
      '',
      `- **Playbook Key:** \`${key}\` | **Ecosystem:** \`${playbook.ecosystem}\` | **Track:** \`${playbook.track}\``,
      `- **Source App (First Verified):** \`${playbook.sourceApp || 'unknown'}\` | **CVE(s):** ${(playbook.cveIds || []).map((c) => `\`${c}\``).join(', ')}`,
      ...(playbook.codemod
        ? [
            `- **Zero-Token AST Codemod Hint (\`${playbook.codemod.tool}\`):** \`${playbook.codemod.recipe}\``,
            `  - \`${playbook.codemod.command}\``
          ]
        : []),
      `- **Breaking API / Risk Summary:** ${playbook.breakingSummary || 'Verify call-site signatures and runtime serialization/HTTP behavior.'}`,
      `- **Required Confidence Dimensions (Mock-Isolated):** ${(playbook.requiredDimensions || []).join(', ') || 'BOUNDARY_HAPPY_PATH, EDGE_AND_ERROR_CONTRACT, BREAKING_API_DELTA, EXPLOIT_OR_REMOVAL_PROOF, FRAMEWORK_BOOTSTRAP'}`,
      `- **Token-Saving Reuse Instruction:** Inject this compact recipe (~250 tokens) into App #2..#N instead of re-exploring upstream changelogs or rewriting test templates from scratch.`,
      ''
    ].join('\n');
    atomicWriteFileSync(mdPath, mdLines);
    return { jsonPath, mdPath, payload };
  } catch {
    return null;
  }
}
