import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const _mavenDepTreeCache = new Map(); // sha256(reactorPoms) -> stdout
import { compactToolOutput } from '../../harness/lib/aci-logger.mjs';
import { buildMavenAcceleration } from '../../harness/lib/build-accelerator.mjs';
import { resolveAdaptiveBuildTimeoutMs, spawnAsync } from '../../harness/lib/exec-async.mjs';
import {
  collectReactorPomFiles,
  findAllStaleOverridesRecursive,
  findStaleOverridesAfterParentUpgrade,
  matchFindingToBomRole,
  parsePomHierarchy
} from '../../harness/lib/maven-bom-resolver.mjs';
import { FAST_FAIL_BUILD_ABORT_RE } from '../../harness/lib/nexus-quarantine.mjs';
import { computePerWorkerThreadBudget } from '../../harness/lib/runtime-context.mjs';
import { getStateDir, normalizeRelPath } from '../../harness/lib/state-machine.mjs';

let cachedMvndAvailable = null;

function isMvndAvailable() {
  if (cachedMvndAvailable !== null) return cachedMvndAvailable;
  const mode = String(process.env.FOSS_USE_MVND || 'auto').toLowerCase();
  if (mode === '0' || mode === 'false' || mode === 'off') {
    cachedMvndAvailable = false;
    return false;
  }
  const exts = process.platform === 'win32' ? ['.exe', '.cmd', '.bat'] : [''];
  const pathDirs = String(process.env.PATH || '').split(path.delimiter).filter(Boolean);
  for (const d of pathDirs) {
    for (const ext of exts) {
      if (fs.existsSync(path.join(d, `mvnd${ext}`))) {
        cachedMvndAvailable = true;
        return true;
      }
    }
  }
  cachedMvndAvailable = false;
  return false;
}

function resolveMavenExecutable(repoDir) {
  const isWin = process.platform === 'win32';
  const wrapper = path.join(repoDir, isWin ? 'mvnw.cmd' : 'mvnw');
  if (fs.existsSync(wrapper)) return { exe: wrapper, isMvnd: false };
  if (isMvndAvailable()) return { exe: isWin ? 'mvnd.cmd' : 'mvnd', isMvnd: true };
  return { exe: isWin ? 'mvn.cmd' : 'mvn', isMvnd: false };
}

function hasPomModules(repoDir) {
  try {
    const pomPath = path.join(repoDir, 'pom.xml');
    if (fs.existsSync(pomPath)) {
      return /<modules>[\s\S]*?<module>/i.test(fs.readFileSync(pomPath, 'utf8'));
    }
  } catch {
    // ignore
  }
  return false;
}

export function isPomOnlyParentRepo(repoDir) {
  try {
    const pomPath = path.join(repoDir, 'pom.xml');
    if (!fs.existsSync(pomPath)) return false;
    const pom = fs.readFileSync(pomPath, 'utf8');
    if (!/<packaging>\s*pom\s*<\/packaging>/i.test(pom)) return false;
    if (/<modules>[\s\S]*?<module>/i.test(pom)) return false;
    return !fs.existsSync(path.join(repoDir, 'src', 'main', 'java')) && !fs.existsSync(path.join(repoDir, 'src', 'test', 'java'));
  } catch {
    return false;
  }
}

/**
 * Builds hardened Maven 3.9+ Resolver fast-fail & parallelism flags:
 * - Caps HTTP read timeout at 45s (down from Maven's 30-MINUTE 1800000ms default!) and retries at 1
 * - Boosts Aether connector & metadata threads to 16 + `-ntp` + `-nsu`
 * - Enables Split Local Repository + optional run-scoped `localPrefix` (for Wave 0 Parent BOM overlay)
 * - Dynamically scales `-T` inversely with `activeWorkers` (and NEVER passes `-T` to `dependency:tree`!)
 */
export function buildParallelMavenFlags(
  repoDir,
  args,
  {
    activeWorkers = 1,
    allowParallelReactor = true,
    localRepoPrefix = null,
    skipQualityPlugins = false,
    offline = false,
    reuseForks = true,
    isMvnd = false
  } = {}
) {
  const hasFlag = (needle) => args.some((a) => String(a).includes(needle));
  const accel = buildMavenAcceleration({
    args,
    activeWorkers,
    offline,
    reuseForks,
    skipQualityPlugins,
    isMultiModule: allowParallelReactor && hasPomModules(repoDir),
    isMvnd
  });
  const extra = [...accel.extraFlags];
  if (localRepoPrefix && !hasFlag('aether.enhancedLocalRepository.localPrefix')) {
    extra.push(`-Daether.enhancedLocalRepository.localPrefix=${localRepoPrefix}`);
  }
  return [...extra, ...args];
}

async function runMaven(
  repoDir,
  args,
  phase = 'maven',
  {
    signal = null,
    timeoutMs = null,
    activeWorkers = 1,
    allowParallelReactor = true,
    localRepoPrefix = null,
    skipQualityPlugins = false,
    offline = false,
    reuseForks = true,
    fastFailOnQuarantine = true,
    runtimeEnv = null,
    extraMavenArgs = null
  } = {}
) {
  const adaptive = resolveAdaptiveBuildTimeoutMs({
    ecosystem: 'java-maven',
    phase: phase.includes('inventory') || phase.includes('resolve') ? 'inventory' : 'build',
    requestedTimeoutMs: timeoutMs
  });
  const { exe, isMvnd } = resolveMavenExecutable(repoDir);
  const mergedArgs = Array.isArray(extraMavenArgs) && extraMavenArgs.length > 0 ? [...extraMavenArgs, ...args] : args;
  const accel = buildMavenAcceleration({
    args: mergedArgs,
    activeWorkers,
    localRepoPrefix,
    offline,
    reuseForks,
    skipQualityPlugins,
    isMultiModule: allowParallelReactor && hasPomModules(repoDir),
    isMvnd
  });
  const fullArgs = [...mergedArgs, ...accel.extraFlags];
  const isWinCmd = process.platform === 'win32' && exe.toLowerCase().endsWith('.cmd');
  const mergedEnv =
    Object.keys(accel.extraEnv).length > 0 || (runtimeEnv && Object.keys(runtimeEnv).length > 0)
      ? { ...process.env, ...accel.extraEnv, ...(runtimeEnv || {}) }
      : process.env;
  const spawnOpts = {
    cwd: repoDir,
    env: mergedEnv,
    maxBuffer: 15 * 1024 * 1024,
    signal,
    timeoutMs: adaptive.timeoutMs,
    idleTimeoutMs: adaptive.idleTimeoutMs,
    maxTimeoutMs: adaptive.maxTimeoutMs,
    ...(fastFailOnQuarantine ? { abortOnOutputPattern: FAST_FAIL_BUILD_ABORT_RE } : {})
  };
  const res = isWinCmd
    ? await spawnAsync('cmd.exe', ['/d', '/c', exe, ...fullArgs], spawnOpts)
    : await spawnAsync(exe, fullArgs, spawnOpts);
  const digest = compactToolOutput({
    logDir: path.join(getStateDir(repoDir), 'logs'),
    phase,
    rawStdout: res.stdout || '',
    rawStderr: res.stderr || '',
    exitCode: res.status ?? 1,
    maxLines: 80
  });
  return {
    ok: (res.status ?? 1) === 0,
    exitCode: res.status ?? 1,
    stdout: res.stdout || '',
    stderr: res.stderr || '',
    timedOut: Boolean(res.timedOut),
    earlyAborted: Boolean(res.earlyAborted),
    earlyAbortMatch: res.earlyAbortMatch || null,
    digest
  };
}

function parsePomProperties(pomText) {
  const props = {};
  const propBlock = pomText.match(/<properties>([\s\S]*?)<\/properties>/);
  if (propBlock) {
    for (const m of propBlock[1].matchAll(/<([a-zA-Z0-9._-]+)>([^<]+)<\/\1>/g)) {
      props[m[1]] = m[2].trim();
    }
  }
  return props;
}

function resolveProp(val, props) {
  if (!val) return val;
  return val.replace(/\$\{([^}]+)\}/g, (_, k) => props[k] || `\${${k}}`);
}

function stripXmlComments(xml) {
  return String(xml || '').replace(/<!--[\s\S]*?-->/g, '');
}

function extractPomModules(pomText) {
  const clean = stripXmlComments(pomText);
  const modBlock = clean.match(/<modules>([\s\S]*?)<\/modules>/);
  if (!modBlock) return [];
  const mods = [];
  for (const m of modBlock[1].matchAll(/<module>([^<]+)<\/module>/g)) {
    const val = m[1].trim();
    if (val && !val.includes('..')) mods.push(val);
  }
  return Array.from(new Set(mods));
}

function maskXmlSections(xml, tags = []) {
  let masked = String(xml || '').replace(/<!--[\s\S]*?-->/g, (m) => ' '.repeat(m.length));
  for (const tag of tags) {
    const re = new RegExp(`<${tag}\\b[^>]*>[\\s\\S]*?<\\/${tag}>`, 'g');
    masked = masked.replace(re, (m) => ' '.repeat(m.length));
  }
  return masked;
}

function parsePomDependencies(pomText, inheritedProps = {}) {
  const cleanPom = stripXmlComments(pomText);
  const props = { ...inheritedProps, ...parsePomProperties(cleanPom) };
  const deps = [];
  // Exclude <dependencyManagement> AND <build><plugins> so plugin dependencies never pollute compile deps!
  const depsSection = cleanPom
    .replace(/<dependencyManagement>[\s\S]*?<\/dependencyManagement>/g, '')
    .replace(/<build>[\s\S]*?<\/build>/g, '');
  for (const m of depsSection.matchAll(/<dependency>([\s\S]*?)<\/dependency>/g)) {
    const block = m[1];
    const groupId = block.match(/<groupId>([^<]+)<\/groupId>/)?.[1]?.trim();
    const artifactId = block.match(/<artifactId>([^<]+)<\/artifactId>/)?.[1]?.trim();
    const rawVersion = block.match(/<version>([^<]+)<\/version>/)?.[1]?.trim() || 'managed';
    const scope = block.match(/<scope>([^<]+)<\/scope>/)?.[1]?.trim() || 'compile';
    if (!groupId || !artifactId) continue;
    const version = resolveProp(rawVersion, props);
    deps.push({
      group: groupId,
      name: artifactId,
      version,
      rawVersion,
      scope,
      direct: true,
      purl: `pkg:maven/${groupId}/${artifactId}@${version}`
    });
  }
  return { props, deps };
}

function collectJavaFiles(dir, acc = []) {
  if (!fs.existsSync(dir)) return acc;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      // Avoid double-scanning src/main/resources (handled cleanly by collectResourceFiles!)
      if (entry.name === 'resources' && path.basename(dir) === 'main') continue;
      collectJavaFiles(full, acc);
    } else if (entry.isFile() && /\.(java|kt)$/i.test(entry.name)) {
      acc.push(full);
    }
  }
  return acc;
}

export async function detect(repoDir) {
  const pomPath = path.join(repoDir, 'pom.xml');
  if (fs.existsSync(pomPath)) {
    return {
      matched: true,
      confidence: 1.0,
      buildTool: fs.existsSync(path.join(repoDir, 'mvnw')) || fs.existsSync(path.join(repoDir, 'mvnw.cmd')) ? 'mvnw' : 'maven',
      manifests: ['pom.xml']
    };
  }
  return { matched: false, confidence: 0, buildTool: null, manifests: [] };
}

export async function inventory(
  repoDir,
  {
    skipMavenExec = false,
    signal = null,
    timeoutMs = 300_000,
    localRepoPrefix = null,
    activeWorkers = 1,
    runtimeEnv = null,
    extraMavenArgs = null
  } = {}
) {
  const pomPath = path.join(repoDir, 'pom.xml');
  const pomText = fs.readFileSync(pomPath, 'utf8');
  const { props: rootProps, deps } = parsePomDependencies(pomText);
  const bomGraph = parsePomHierarchy(pomText, { repoDir, pomPath: 'pom.xml' });
  const byKey = new Map(deps.map((d) => [`${d.group}:${d.name}`, d]));

  // Recursive multi-level Maven reactor support: walk ALL nested `<modules>` pom.xml files
  // (`pom.xml -> services/pom.xml -> services/payment-api/pom.xml`) while inheriting parent properties!
  const reactorPoms = collectReactorPomFiles(repoDir);
  const propsByDir = new Map([['', rootProps]]);
  for (const modEntry of reactorPoms) {
    if (modEntry.depth === 0) continue;
    try {
      const parentDir = path.posix.dirname(modEntry.dirRel) === '.' ? '' : path.posix.dirname(modEntry.dirRel);
      const inheritedProps = propsByDir.get(parentDir) || rootProps;
      const parsedSub = parsePomDependencies(modEntry.pomText, inheritedProps);
      propsByDir.set(modEntry.dirRel, parsedSub.props);
      for (const sd of parsedSub.deps) {
        const sk = `${sd.group}:${sd.name}`;
        if (!byKey.has(sk)) {
          byKey.set(sk, { ...sd, module: modEntry.dirRel, pomPath: modEntry.relPomPath });
        } else if (byKey.get(sk).version === 'managed' && sd.version && sd.version !== 'managed') {
          byKey.set(sk, { ...byKey.get(sk), version: sd.version, purl: sd.purl, module: modEntry.dirRel });
        }
      }
      // Also capture any distinct external `<parent>` or `<scope>import</scope>` BOM declared on nested submodules!
      for (const subBom of modEntry.bomGraph?.bomArtifacts || []) {
        if (subBom.ownership === 'IN_REPO') continue;
        if (!byKey.has(subBom.packageKey)) {
          byKey.set(subBom.packageKey, {
            group: subBom.group,
            name: subBom.name,
            version: subBom.version,
            scope: subBom.role === 'PARENT_POM' ? 'parent' : 'import',
            direct: true,
            role: subBom.role,
            ownership: subBom.ownership,
            module: modEntry.dirRel,
            purl: subBom.purl
          });
        }
      }
    } catch {
      // non-fatal
    }
  }

  // Include <parent> POM and <dependencyManagement> <scope>import</scope> BOMs in inventory
  // so CVEs targeting a Parent POM or imported BOM resolve installedVersion cleanly.
  for (const bomArt of bomGraph.bomArtifacts || []) {
    if (!byKey.has(bomArt.packageKey)) {
      byKey.set(bomArt.packageKey, {
        group: bomArt.group,
        name: bomArt.name,
        version: bomArt.version,
        scope: bomArt.role === 'PARENT_POM' ? 'parent' : 'import',
        direct: true,
        role: bomArt.role,
        ownership: bomArt.ownership,
        purl: bomArt.purl
      });
    }
  }

  const coConsumers = {};
  let resolutionSource = 'pom-static';

  if (!skipMavenExec) {
    const pomHash = crypto.createHash('sha256').update(pomText);
    for (const modEntry of reactorPoms) {
      if (modEntry.depth > 0 && modEntry.pomText) pomHash.update(modEntry.relPomPath).update(modEntry.pomText);
    }
    const depTreeKey = `${path.resolve(repoDir)}::${pomHash.digest('hex').slice(0, 16)}`;
    let treeStdout = _mavenDepTreeCache.get(depTreeKey) ?? null;
    if (treeStdout == null) {
      const tree = await runMaven(repoDir, ['-B', 'dependency:tree', '-DoutputType=text'], 'inventory-tree', {
        signal,
        timeoutMs,
        allowParallelReactor: false,
        activeWorkers,
        localRepoPrefix,
        runtimeEnv,
        extraMavenArgs
      });
      if (tree.ok) {
        treeStdout = tree.stdout || '';
        if (_mavenDepTreeCache.size > 64) _mavenDepTreeCache.clear();
        _mavenDepTreeCache.set(depTreeKey, treeStdout);
      }
    }
    if (treeStdout != null) {
      resolutionSource = 'maven-dependency-tree';
      const stack = [];
      for (const line of treeStdout.split(/\r?\n/)) {
        const clean = line.replace(/^\[INFO\]\s*/, '');
        const match = clean.match(/^([|+\\\s-]*?)([a-zA-Z0-9._-]+):([a-zA-Z0-9._-]+):[a-zA-Z0-9._-]+:([^:\s]+)(?::([a-z]+))?/);
        if (!match) continue;
        const depth = Math.floor(match[1].length / 3);
        const [, , group, name, version, scope = 'compile'] = match;
        const key = `${group}:${name}`;
        stack[depth] = key;
        stack.length = depth + 1;
        if (depth > 1 && stack[depth - 1]) {
          if (!coConsumers[key]) coConsumers[key] = new Set();
          coConsumers[key].add(stack[depth - 1]);
        }
        if (!byKey.has(key)) {
          byKey.set(key, {
            group,
            name,
            version,
            scope,
            direct: depth <= 1,
            purl: `pkg:maven/${group}/${name}@${version}`
          });
        } else if (byKey.get(key).version === 'managed') {
          byKey.get(key).version = version;
          byKey.get(key).purl = `pkg:maven/${group}/${name}@${version}`;
        }
      }
    }
  }

  const coConsumerLists = Object.fromEntries(
    Object.entries(coConsumers).map(([k, set]) => [k, Array.from(set)])
  );

  return {
    format: 'cyclonedx-1.5',
    resolutionSource,
    components: Array.from(byKey.values()),
    coConsumers: coConsumerLists,
    bomGraph
  };
}

function stripJavaCommentsPreservingLines(source) {
  // Replace block comments with equivalent newlines, and strip // line comments outside string literals
  const withoutBlocks = source.replace(/\/\*[\s\S]*?\*\//g, (match) => match.replace(/[^\r\n]/g, ' '));
  return withoutBlocks.replace(/(["'])(?:\\.|(?!\1).)*\1|\/\/[^\r\n]*/g, (match, quote) =>
    quote ? match : ''
  );
}

function deriveFallbackJavaPrefixes(packageKey) {
  const pkg = String(packageKey || '').trim();
  if (!pkg) return [];
  const [group, artifact] = pkg.includes(':') ? pkg.split(':') : [pkg, null];
  const out = new Set();
  if (group && group.includes('.')) out.add(group);
  if (artifact) {
    const cleanArt = artifact.replace(/-/g, '.');
    if (group) out.add(`${group}.${cleanArt}`);
    out.add(artifact);
  }
  return Array.from(out).filter((p) => p.length >= 3);
}

function collectResourceFiles(resourcesRoot, acc = []) {
  if (!fs.existsSync(resourcesRoot)) return acc;
  for (const entry of fs.readdirSync(resourcesRoot, { withFileTypes: true })) {
    const full = path.join(resourcesRoot, entry.name);
    if (entry.isDirectory()) collectResourceFiles(full, acc);
    else if (
      /\.(xml|ya?ml|properties|factories|imports|html|ftl|jsp|vm)$/i.test(entry.name) ||
      full.replace(/\\/g, '/').includes('/META-INF/services/')
    ) {
      acc.push(full);
    }
  }
  return acc;
}

export async function reachability(repoDir, finding, { coConsumers = {}, bomGraph = null, scanContext = null } = {}) {
  // Fail-closed Parent POM / Imported BOM guard:
  // A <packaging>pom</packaging> parent or BOM has zero .java classes of its own, so static import scanning
  // would find 0 hits. NEVER misclassify a Parent POM or imported BOM as UNREACHABLE (Track A/B)!
  let effectiveBomGraph = bomGraph;
  if (!effectiveBomGraph) {
    const pomPath = path.join(repoDir, 'pom.xml');
    if (fs.existsSync(pomPath)) {
      effectiveBomGraph = parsePomHierarchy(fs.readFileSync(pomPath, 'utf8'), { repoDir, pomPath: 'pom.xml' });
    }
  }
  const bomRole = matchFindingToBomRole(finding, effectiveBomGraph);
  if (bomRole.isBomOrParent) {
    return {
      status: 'REACHABLE',
      confidence: 0.95,
      packageReferenceCount: 1,
      symbolMatchCount: 0,
      reflectionHitCount: 0,
      configRefCount: 1,
      transitiveDependents: Math.max(1, (coConsumers[finding.packageKey] || []).length),
      transitiveParents: coConsumers[finding.packageKey] || [],
      bomRole: bomRole.role,
      parentOwnership: bomRole.ownership,
      vexEligible: false,
      deadRemovalEligible: false,
      failClosedReason: `Artifact ${finding.packageKey} is a Maven ${bomRole.role} (${bomRole.ownership}) governing inherited dependencies/plugins — never eligible for Track B removal or Track A OpenVEX suppression.`,
      evidence: [
        {
          file: 'pom.xml',
          line: 1,
          snippet: `${bomRole.role}: ${bomRole.artifact.packageKey}@${bomRole.artifact.version} (${bomRole.ownership})`,
          kind: 'maven-parent-or-bom'
        }
      ]
    };
  }

  const { files, resourceFiles } = scanContext
    ? scanContext.getOrCompute('__java_maven_reach_files__', () => {
        const mainRoot = path.join(repoDir, 'src', 'main');
        const fList = collectJavaFiles(mainRoot);
        const rList = collectResourceFiles(path.join(mainRoot, 'resources'));
        for (const modEntry of collectReactorPomFiles(repoDir)) {
          if (modEntry.depth === 0 || !modEntry.dirRel) continue;
          const subMain = path.join(repoDir, modEntry.dirRel, 'src', 'main');
          collectJavaFiles(subMain, fList);
          collectResourceFiles(path.join(subMain, 'resources'), rList);
        }
        return { files: fList, resourceFiles: rList };
      })
    : (() => {
        const mainRoot = path.join(repoDir, 'src', 'main');
        const fList = collectJavaFiles(mainRoot);
        const rList = collectResourceFiles(path.join(mainRoot, 'resources'));
        for (const modEntry of collectReactorPomFiles(repoDir)) {
          if (modEntry.depth === 0 || !modEntry.dirRel) continue;
          const subMain = path.join(repoDir, modEntry.dirRel, 'src', 'main');
          collectJavaFiles(subMain, fList);
          collectResourceFiles(path.join(subMain, 'resources'), rList);
        }
        return { files: fList, resourceFiles: rList };
      })();
  const explicitPrefixes = (finding.importPrefixes || []).filter(Boolean);
  const derivedPrefixes = explicitPrefixes.length > 0 ? [] : deriveFallbackJavaPrefixes(finding.packageKey);
  const importPrefixes = explicitPrefixes.length > 0 ? explicitPrefixes : derivedPrefixes;
  const symbolRegexes = (finding.vulnerableSymbols || []).map((s) => new RegExp(s));
  const reflectionRegexes = (finding.reflectionSinks || []).map((s) => new RegExp(s));

  // Fail-closed: if neither importPrefixes nor packageKey is known, NEVER claim UNREACHABLE
  if (importPrefixes.length === 0) {
    return {
      status: 'POTENTIALLY_REACHABLE',
      confidence: 0.4,
      packageReferenceCount: 0,
      symbolMatchCount: 0,
      reflectionHitCount: 0,
      configRefCount: 0,
      transitiveDependents: (coConsumers[finding.packageKey] || []).length,
      transitiveParents: coConsumers[finding.packageKey] || [],
      failClosedReason: 'No importPrefixes or resolvable packageKey available — fail closed to POTENTIALLY_REACHABLE',
      evidence: []
    };
  }

  const evidence = [];
  let packageReferenceCount = 0;
  let symbolMatchCount = 0;
  let reflectionHitCount = 0;
  let configRefCount = 0;

  for (const absFile of files) {
    const rel = normalizeRelPath(path.relative(repoDir, absFile));
    const ext = path.extname(absFile).toLowerCase();
    const lines = scanContext
      ? (/\.(java|kt)$/i.test(absFile) ? scanContext.getStrippedLines(rel, ext) : scanContext.getLines(rel)) || []
      : (() => {
          const raw = fs.readFileSync(absFile, 'utf8');
          const codeOnly = /\.(java|kt)$/i.test(absFile) ? stripJavaCommentsPreservingLines(raw) : raw;
          return codeOnly.split(/\r?\n/);
        })();
    let fileImportsPackage = false;

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (importPrefixes.some((p) => line.includes(p))) {
        fileImportsPackage = true;
        packageReferenceCount++;
        evidence.push({ file: rel, line: i + 1, snippet: line.trim(), kind: 'import-or-ref' });
      }
      if (reflectionRegexes.some((re) => re.test(line))) {
        reflectionHitCount++;
        evidence.push({ file: rel, line: i + 1, snippet: line.trim(), kind: 'reflection-or-config-sink' });
      }
    }

    if (fileImportsPackage && symbolRegexes.length > 0) {
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        if (symbolRegexes.some((re) => re.test(line))) {
          symbolMatchCount++;
          evidence.push({ file: rel, line: i + 1, snippet: line.trim(), kind: 'vulnerable-symbol' });
        }
      }
    }
  }

  // Scan non-code Spring/XML/YAML/properties/SPI resources under src/main/resources
  for (const absRes of resourceFiles) {
    const rel = normalizeRelPath(path.relative(repoDir, absRes));
    const lines = scanContext ? scanContext.getLines(rel) || [] : fs.readFileSync(absRes, 'utf8').split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (importPrefixes.some((p) => line.includes(p))) {
        configRefCount++;
        evidence.push({ file: rel, line: i + 1, snippet: line.trim(), kind: 'config-or-spi-ref' });
      } else if (symbolRegexes.length > 0 && symbolRegexes.some((re) => re.test(line))) {
        configRefCount++;
        evidence.push({ file: rel, line: i + 1, snippet: line.trim(), kind: 'config-or-template-symbol' });
      }
    }
  }

  const transitiveParents = coConsumers[finding.packageKey] || [];
  const transitiveDependents = transitiveParents.length;

  let status;
  let confidence;
  if (symbolMatchCount > 0) {
    status = 'REACHABLE';
    confidence = 0.95;
  } else if (reflectionHitCount > 0 || configRefCount > 0) {
    status = 'POTENTIALLY_REACHABLE';
    confidence = 0.72;
  } else if (packageReferenceCount > 0 && symbolRegexes.length === 0) {
    // Fail-safe conservatism: referenced package with unknown vulnerable symbol cannot be called UNREACHABLE
    status = 'POTENTIALLY_REACHABLE';
    confidence = 0.6;
  } else if (packageReferenceCount === 0 && transitiveDependents > 0) {
    // Fail-safe conservatism: a transitive dependency pulled in by a parent library may still be invoked inside that JAR
    status = 'POTENTIALLY_REACHABLE';
    confidence = 0.6;
  } else if (derivedPrefixes.length > 0 && symbolRegexes.length === 0) {
    // Uncataloged CVE with derived fallback prefixes only: cannot prove 0 usage safely
    status = 'POTENTIALLY_REACHABLE';
    confidence = 0.55;
  } else {
    status = 'UNREACHABLE';
    confidence = packageReferenceCount === 0 ? 0.92 : 0.88;
  }

  return {
    status,
    confidence,
    packageReferenceCount,
    symbolMatchCount,
    reflectionHitCount,
    configRefCount,
    transitiveDependents,
    transitiveParents,
    evidence
  };
}

export async function characterize(repoDir, { testClass = null, signal = null, timeoutMs = null, activeWorkers = 1, localRepoPrefix = null, runtimeEnv = null, extraMavenArgs = null } = {}) {
  if (!testClass && isPomOnlyParentRepo(repoDir)) {
    const run = await runMaven(repoDir, ['-B', 'validate'], 'characterize-pom-only', {
      signal,
      timeoutMs: timeoutMs != null ? Math.min(timeoutMs, 180_000) : 180_000,
      activeWorkers,
      localRepoPrefix,
      runtimeEnv,
      extraMavenArgs
    });
    return {
      passed: run.ok,
      exitCode: run.exitCode,
      timedOut: Boolean(run.timedOut),
      pomOnlyFastPath: true,
      earlyAborted: run.earlyAborted,
      earlyAbortMatch: run.earlyAbortMatch,
      digest: run.digest
    };
  }
  const args = ['-B', 'test'];
  if (testClass) args.push(`-Dtest=${testClass}`);
  const run = await runMaven(repoDir, args, 'characterize', { signal, timeoutMs, activeWorkers, localRepoPrefix, runtimeEnv, extraMavenArgs });
  return {
    passed: run.ok,
    exitCode: run.exitCode,
    timedOut: Boolean(run.timedOut),
    earlyAborted: run.earlyAborted,
    earlyAbortMatch: run.earlyAbortMatch,
    digest: run.digest
  };
}

/**
 * Fast 3–8s Maven dependency pre-resolution gate (`dependency:resolve -DincludeScope=test`)
 * that catches Nexus 403 quarantine or missing transitive POMs BEFORE javac / Spring Boot tests start!
 */
export async function resolveDependencies(repoDir, { signal = null, timeoutMs = 180_000, activeWorkers = 1, localRepoPrefix = null, runtimeEnv = null, extraMavenArgs = null } = {}) {
  const run = await runMaven(repoDir, ['-B', 'dependency:resolve', '-DincludeScope=test'], 'pre-resolve', {
    signal,
    timeoutMs,
    activeWorkers,
    localRepoPrefix,
    runtimeEnv,
    extraMavenArgs,
    fastFailOnQuarantine: true
  });
  return {
    ok: run.ok,
    exitCode: run.exitCode,
    timedOut: Boolean(run.timedOut),
    earlyAborted: run.earlyAborted,
    earlyAbortMatch: run.earlyAbortMatch,
    stdout: run.stdout,
    stderr: run.stderr,
    digest: run.digest
  };
}

function removeStaleOverridesFromPom(pomText, staleOverrides = []) {
  let updated = pomText;
  const cleaned = [];
  for (const ov of staleOverrides) {
    if (ov.kind === 'PROPERTY' && ov.propertyName) {
      const escProp = ov.propertyName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      const propLineRe = new RegExp(`(?:^[ \\t]*<!--[^>]*FOSS-(?:TACTICAL-OVERRIDE|REMEDIATOR)[^>]*-->[ \\t]*\\r?\\n)?^[ \\t]*<${escProp}>[^<]+</${escProp}>[ \\t]*\\r?\\n?`, 'm');
      if (propLineRe.test(updated)) {
        updated = updated.replace(propLineRe, '');
        cleaned.push(ov);
      }
    } else if ((ov.kind === 'DEPENDENCY_MANAGEMENT' || ov.kind === 'IMPORTED_BOM') && ov.packageKey) {
      const [g, a] = ov.packageKey.split(':');
      if (!g || !a) continue;
      const dmMatch = updated.match(/<dependencyManagement>[\s\S]*?<\/dependencyManagement>/);
      if (dmMatch) {
        const dmBlock = dmMatch[0];
        const depRe = new RegExp(
          `(?:\\s*<!--[^>]*FOSS-(?:TACTICAL-OVERRIDE|REMEDIATOR)[^>]*-->)?\\s*<dependency>\\s*<groupId>${g.replace(/\./g, '\\.')}</groupId>\\s*<artifactId>${a.replace(/\./g, '\\.')}</artifactId>[\\s\\S]*?</dependency>`,
          'm'
        );
        if (depRe.test(dmBlock)) {
          const newDm = dmBlock.replace(depRe, '');
          updated = updated.replace(dmBlock, newDm);
          cleaned.push(ov);
        }
      }
    } else if (ov.kind === 'DIRECT_DEPENDENCY_VERSION' && ov.packageKey) {
      const [g, a] = ov.packageKey.split(':');
      if (!g || !a) continue;
      // Strip ONLY the redundant <version> tag inside <dependencies> (never touching <dependencyManagement> or <build>)
      const masked = maskXmlSections(updated, ['build', 'dependencyManagement', 'parent']);
      let stripped = false;
      for (const m of masked.matchAll(/<dependency>[\s\S]*?<\/dependency>/g)) {
        const candidate = updated.slice(m.index, m.index + m[0].length);
        const cg = candidate.match(/<groupId>([^<]+)<\/groupId>/)?.[1]?.trim();
        const ca = candidate.match(/<artifactId>([^<]+)<\/artifactId>/)?.[1]?.trim();
        if (cg === g && ca === a && /<version>[^<]+<\/version>/.test(candidate)) {
          const withoutVer = candidate.replace(/[ \t]*<version>[^<]+<\/version>[ \t]*\r?\n?/, '');
          updated = updated.slice(0, m.index) + withoutVer + updated.slice(m.index + m[0].length);
          stripped = true;
          break;
        }
      }
      if (stripped) cleaned.push(ov);
    }
  }
  return { pomText: updated, cleaned };
}

/**
 * Scrubs stale overrides recursively across root `pom.xml` AND all multi-module `<modules>/<module>/pom.xml`
 * files after a Parent POM or imported BOM upgrade (OpenRewrite `RemoveRedundantDependencyVersions` equivalent).
 */
export function scrubStaleOverridesAcrossReactor(repoDir, staleOverrides = []) {
  const byFile = new Map();
  for (const ov of staleOverrides || []) {
    const rel = String(ov.file || 'pom.xml').replace(/\\/g, '/');
    if (!byFile.has(rel)) byFile.set(rel, []);
    byFile.get(rel).push(ov);
  }
  const changedFiles = [];
  const cleaned = [];
  for (const [rel, list] of byFile.entries()) {
    const abs = path.resolve(repoDir, rel);
    if (!fs.existsSync(abs)) continue;
    const before = fs.readFileSync(abs, 'utf8');
    const res = removeStaleOverridesFromPom(before, list);
    if (res.cleaned.length > 0 && res.pomText !== before) {
      fs.writeFileSync(abs, res.pomText, 'utf8');
      changedFiles.push(rel);
      cleaned.push(...res.cleaned);
    }
  }
  return { changedFiles, cleaned };
}

function upsertPomProperty(pomText, propName, value, comment = null) {
  const escProp = propName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const propRe = new RegExp(`(<${escProp}>)([^<]+)(</${escProp}>)`);
  const commentLine = comment ? `    <!-- ${comment} -->\n` : '';
  if (propRe.test(pomText)) {
    return pomText.replace(propRe, `$1${value}$3`);
  }
  if (/<properties>/.test(pomText)) {
    return pomText.replace(/([^\r\n])?([ \t]*)<\/properties>/, (_, prev, indent) =>
      `${prev ? `${prev}\n` : ''}${commentLine}    <${propName}>${value}</${propName}>\n${indent || '  '}</properties>`
    );
  }
  if (/<dependencies>/.test(pomText)) {
    return pomText.replace(
      /<dependencies>/,
      `<properties>\n${commentLine}    <${propName}>${value}</${propName}>\n  </properties>\n\n  <dependencies>`
    );
  }
  return pomText.replace(
    /<\/project>/,
    `  <properties>\n${commentLine}    <${propName}>${value}</${propName}>\n  </properties>\n</project>`
  );
}

/**
 * Deterministic manifest-only remediation for Maven pom.xml:
 * - Tier 1 removal (`REMOVE_DEPENDENCY` — guarded against removing `<parent>` or imported BOMs)
 * - Tier 2 `<parent>` POM upgrade (`UPDATE_PARENT_VERSION`) + automatic stale override cleanup
 * - Tier 2 `<scope>import</scope>` BOM upgrade (`UPDATE_BOM_VERSION`) + stale override cleanup
 * - Tier 2 Cohesive BOM family property override (`BOM_FAMILY_PROPERTY_OVERRIDE`) or family BOM import (`BOM_FAMILY_IMPORT_OVERRIDE`)
 * - Tier 2 direct version / property bump & transitive `<dependencyManagement>` pin
 * Tier 3/4 source-code patches are executed by @foss-remediator under guardrail plugin control.
 */
function syncExplicitVersionsInDescendantModules(repoDir, groupId, artifactId, targetVersion) {
  const subUpdated = [];
  for (const modEntry of collectReactorPomFiles(repoDir)) {
    if (modEntry.depth === 0 || !modEntry.inheritsFromRootChain) continue;
    const subRaw = fs.readFileSync(modEntry.absPomPath, 'utf8');
    // Mask only <build> and <parent> so BOTH explicit <dependencies> AND intermediate submodule <dependencyManagement> pins are synced!
    const subMasked = maskXmlSections(subRaw, ['build', 'parent']);
    let subNew = subRaw;
    let changed = false;
    for (const m of subMasked.matchAll(/<dependency>[\s\S]*?<\/dependency>/g)) {
      const cand = subRaw.slice(m.index, m.index + m[0].length);
      const g = cand.match(/<groupId>([^<]+)<\/groupId>/)?.[1]?.trim();
      const a = cand.match(/<artifactId>([^<]+)<\/artifactId>/)?.[1]?.trim();
      const vm = cand.match(/<version>([^<]+)<\/version>/);
      if (g === groupId && a === artifactId && vm && !/^\$\{(?:revision|sha1|changelist|project\.)/.test(vm[1].trim())) {
        const rep = cand.replace(/(<version>)([^<]+)(<\/version>)/, `$1${targetVersion}$3`);
        subNew = subNew.replace(cand, rep);
        changed = true;
      }
    }
    if (changed && subNew !== subRaw) {
      fs.writeFileSync(modEntry.absPomPath, subNew, 'utf8');
      subUpdated.push(modEntry.relPomPath);
    }
  }
  return subUpdated;
}

export async function remediate(repoDir, plan) {
  const pomPath = path.join(repoDir, 'pom.xml');
  let pom = fs.readFileSync(pomPath, 'utf8');
  const [groupId, artifactId] = String(plan.packageKey || '').split(':');
  if (!groupId || !artifactId) {
    throw new Error(`Invalid Maven packageKey: ${plan.packageKey}`);
  }

  const parsedGraph = parsePomHierarchy(pom, { repoDir, pomPath: 'pom.xml' });
  const mergedGrandparents =
    plan.effectiveParentModel?.grandparents?.length
      ? plan.effectiveParentModel.grandparents
      : plan.bomGraph?.grandparents?.length
        ? plan.bomGraph.grandparents
        : parsedGraph.grandparents || [];
  const bomGraph = { ...parsedGraph, grandparents: mergedGrandparents };
  const bomRole = matchFindingToBomRole({ packageKey: plan.packageKey }, bomGraph);

  if (plan.action === 'REMOVE_DEPENDENCY') {
    if (bomRole.isBomOrParent) {
      return {
        applied: false,
        tier: null,
        remediationMode: 'BLOCKED_PARENT_REMOVAL',
        changedFiles: [],
        summary: `Refused to remove Maven ${bomRole.role} (${plan.packageKey}) — parent POMs and imported BOMs cannot be removed as dead dependencies.`
      };
    }
    // Comment-stripped & <build>/<dependencyManagement>-scoped removal so commented XML or plugin deps are NEVER hit!
    const maskedDirect = maskXmlSections(pom, ['build', 'dependencyManagement']);
    let removeSpan = null;
    for (const m of maskedDirect.matchAll(/<dependency>[\s\S]*?<\/dependency>/g)) {
      const candidate = pom.slice(m.index, m.index + m[0].length);
      const g = candidate.match(/<groupId>([^<]+)<\/groupId>/)?.[1]?.trim();
      const a = candidate.match(/<artifactId>([^<]+)<\/artifactId>/)?.[1]?.trim();
      if (g === groupId && a === artifactId) {
        let start = m.index;
        while (start > 0 && (pom[start - 1] === ' ' || pom[start - 1] === '\t')) start -= 1;
        if (start > 0 && pom[start - 1] === '\n') start -= 1;
        if (start > 0 && pom[start - 1] === '\r') start -= 1;
        removeSpan = { start, end: m.index + m[0].length };
        break;
      }
    }
    if (!removeSpan) {
      // Multi-level reactor fallback: search nested `<modules>` pom.xml files if dependency is declared in a submodule!
      const reactorPoms = collectReactorPomFiles(repoDir);
      const removedFromFiles = [];
      for (const modEntry of reactorPoms) {
        if (modEntry.depth === 0) continue;
        const subRaw = fs.readFileSync(modEntry.absPomPath, 'utf8');
        const subMasked = maskXmlSections(subRaw, ['build', 'dependencyManagement']);
        let subSpan = null;
        for (const m of subMasked.matchAll(/<dependency>[\s\S]*?<\/dependency>/g)) {
          const cand = subRaw.slice(m.index, m.index + m[0].length);
          const g = cand.match(/<groupId>([^<]+)<\/groupId>/)?.[1]?.trim();
          const a = cand.match(/<artifactId>([^<]+)<\/artifactId>/)?.[1]?.trim();
          if (g === groupId && a === artifactId) {
            let start = m.index;
            while (start > 0 && (subRaw[start - 1] === ' ' || subRaw[start - 1] === '\t')) start -= 1;
            if (start > 0 && subRaw[start - 1] === '\n') start -= 1;
            if (start > 0 && subRaw[start - 1] === '\r') start -= 1;
            subSpan = { start, end: m.index + m[0].length };
            break;
          }
        }
        if (subSpan) {
          fs.writeFileSync(modEntry.absPomPath, subRaw.slice(0, subSpan.start) + subRaw.slice(subSpan.end), 'utf8');
          removedFromFiles.push(modEntry.relPomPath);
        }
      }
      if (removedFromFiles.length > 0) {
        return {
          applied: true,
          tier: 1,
          changedFiles: removedFromFiles,
          summary: `Removed unused dependency ${plan.packageKey} from submodule(s): ${removedFromFiles.join(', ')}`
        };
      }
      return { applied: false, tier: 1, changedFiles: [], summary: `Dependency ${plan.packageKey} not found in pom.xml` };
    }
    pom = pom.slice(0, removeSpan.start) + pom.slice(removeSpan.end);
    fs.writeFileSync(pomPath, pom, 'utf8');
    return {
      applied: true,
      tier: 1,
      changedFiles: ['pom.xml'],
      summary: `Removed unused dependency ${plan.packageKey} from pom.xml`
    };
  }

  // Grandparent / higher-level ancestor POM guard:
  // A leaf repo cannot directly bump a Level 2..N grandparent `<parent>` without detaching its immediate `<parent>`.
  // Route through upgrading the immediate `<parent>` (if available in Nexus) or escalating to the owning parent layer!
  if (plan.action === 'UPDATE_VERSION' && bomRole.role === 'GRANDPARENT_POM') {
    return {
      applied: false,
      tier: null,
      remediationMode: 'GRANDPARENT_POM_UPGRADE_VIA_PARENT',
      changedFiles: [],
      summary: `Artifact ${plan.packageKey} is an inherited multi-level GRANDPARENT POM (wrapped by direct <parent> ${bomGraph.parent?.packageKey}@${bomGraph.parent?.version}); upgrade the direct <parent> version or escalate to the owning parent POM rather than detaching or pinning it in <dependencyManagement>.`
    };
  }

  // Parent POM version upgrade (explicit action or auto-detected when packageKey matches <parent>)
  if (
    (plan.action === 'UPDATE_PARENT_VERSION' || (plan.action === 'UPDATE_VERSION' && bomRole.role === 'PARENT_POM')) &&
    plan.targetVersion
  ) {
    if (bomRole.ownership === 'IN_REPO' && !plan.allowInRepoParentEdit) {
      return {
        applied: false,
        tier: 2,
        remediationMode: 'IN_REPO_PARENT_REDIRECT',
        changedFiles: [],
        summary: `Parent ${plan.packageKey} is an in-repo multi-module parent (${bomGraph.parent?.relativePath}); patch the aggregator root pom.xml instead of child modules.`
      };
    }
    const withoutComments = pom.replace(/<!--[\s\S]*?-->/g, (m) => ' '.repeat(m.length));
    const parentMatch = withoutComments.match(/<parent>[\s\S]*?<\/parent>/);
    if (!parentMatch) {
      return { applied: false, tier: 2, changedFiles: [], summary: `<parent> block not found in pom.xml` };
    }
    const parentStart = parentMatch.index;
    const parentEnd = parentStart + parentMatch[0].length;
    const parentBlock = pom.slice(parentStart, parentEnd);
    const updatedParent = parentBlock.replace(/(<version>)([^<]+)(<\/version>)/, `$1${plan.targetVersion}$3`);
    if (updatedParent === parentBlock) {
      return { applied: false, tier: 2, changedFiles: [], summary: `Could not update <parent> version for ${plan.packageKey}` };
    }
    pom = pom.slice(0, parentStart) + updatedParent + pom.slice(parentEnd);

    // Write updated parent version first, then scrub stale overrides recursively across root + all <modules>/*/pom.xml
    fs.writeFileSync(pomPath, pom, 'utf8');
    const staleList =
      plan.staleOverrides ||
      findAllStaleOverridesRecursive(repoDir, {
        upgradedBom: { packageKey: plan.packageKey, targetVersion: plan.targetVersion },
        effectiveNewParentModel: plan.effectiveNewParentModel || null,
        bomMatrix: plan.bomMatrix || null,
        overlayDir: getStateDir(repoDir),
        m2RepoDir: plan.m2RepoDir
      });
    const fallbackStale =
      staleList.length > 0
        ? staleList
        : findStaleOverridesAfterParentUpgrade({
            bomGraph,
            upgradedBom: { packageKey: plan.packageKey, targetVersion: plan.targetVersion },
            bomMatrix: plan.bomMatrix || null,
            overlayDir: getStateDir(repoDir),
            m2RepoDir: plan.m2RepoDir
          });
    const cleanup = scrubStaleOverridesAcrossReactor(repoDir, fallbackStale);
    const changedFiles = Array.from(new Set(['pom.xml', ...cleanup.changedFiles]));
    const cleanNote =
      cleanup.cleaned.length > 0
        ? ` and removed ${cleanup.cleaned.length} stale override(s) (${cleanup.cleaned.map((c) => `${c.file || 'pom.xml'}:${c.propertyName || c.packageKey}`).join(', ')})`
        : '';
    return {
      applied: true,
      tier: 2,
      remediationMode: 'PARENT_POM_VERSION_UPDATE',
      changedFiles,
      cleanedStaleOverrides: cleanup.cleaned,
      summary: `Upgraded <parent> ${plan.packageKey} to ${plan.targetVersion} in pom.xml${cleanNote}`
    };
  }

  // Imported BOM version upgrade (<dependencyManagement> <type>pom</type><scope>import</scope>)
  if (
    (plan.action === 'UPDATE_BOM_VERSION' || (plan.action === 'UPDATE_VERSION' && bomRole.role === 'IMPORTED_BOM')) &&
    plan.targetVersion
  ) {
    const bomEntry = bomRole.artifact;
    if (bomEntry?.propName) {
      pom = upsertPomProperty(pom, bomEntry.propName, plan.targetVersion);
    } else {
      const withoutComments = pom.replace(/<!--[\s\S]*?-->/g, (m) => ' '.repeat(m.length));
      let updated = false;
      for (const m of withoutComments.matchAll(/<dependency>[\s\S]*?<\/dependency>/g)) {
        const candidate = pom.slice(m.index, m.index + m[0].length);
        const g = candidate.match(/<groupId>([^<]+)<\/groupId>/)?.[1]?.trim();
        const a = candidate.match(/<artifactId>([^<]+)<\/artifactId>/)?.[1]?.trim();
        if (g === groupId && a === artifactId && /<scope>\s*import\s*<\/scope>/.test(candidate)) {
          const rep = candidate.replace(/(<version>)([^<]+)(<\/version>)/, `$1${plan.targetVersion}$3`);
          pom = pom.slice(0, m.index) + rep + pom.slice(m.index + m[0].length);
          updated = true;
          break;
        }
      }
      if (!updated) {
        return { applied: false, tier: 2, changedFiles: [], summary: `Imported BOM ${plan.packageKey} not found in pom.xml` };
      }
    }
    fs.writeFileSync(pomPath, pom, 'utf8');
    const staleList =
      plan.staleOverrides ||
      findAllStaleOverridesRecursive(repoDir, {
        upgradedBom: { packageKey: plan.packageKey, targetVersion: plan.targetVersion },
        effectiveNewParentModel: plan.effectiveNewParentModel || null,
        bomMatrix: plan.bomMatrix || null,
        overlayDir: getStateDir(repoDir),
        m2RepoDir: plan.m2RepoDir
      });
    const fallbackStale =
      staleList.length > 0
        ? staleList
        : findStaleOverridesAfterParentUpgrade({
            bomGraph,
            upgradedBom: { packageKey: plan.packageKey, targetVersion: plan.targetVersion },
            bomMatrix: plan.bomMatrix || null,
            overlayDir: getStateDir(repoDir),
            m2RepoDir: plan.m2RepoDir
          });
    const cleanup = scrubStaleOverridesAcrossReactor(repoDir, fallbackStale);
    const changedFiles = Array.from(new Set(['pom.xml', ...cleanup.changedFiles]));
    return {
      applied: true,
      tier: 2,
      remediationMode: 'IMPORTED_BOM_VERSION_UPDATE',
      changedFiles,
      cleanedStaleOverrides: cleanup.cleaned,
      summary: `Upgraded imported BOM ${plan.packageKey} to ${plan.targetVersion} in pom.xml${cleanup.cleaned.length ? ` and scrubbed ${cleanup.cleaned.length} stale override(s)` : ''}`
    };
  }

  // Cohesive BOM family property override (e.g. <tomcat.version>, <jackson-bom.version>, <netty.version>)
  if (
    (plan.action === 'UPDATE_BOM_FAMILY_PROPERTY' ||
      (plan.action === 'UPDATE_VERSION' && plan.overrideMode === 'BOM_FAMILY_PROPERTY_OVERRIDE' && plan.bomPropertyName)) &&
    plan.targetVersion &&
    plan.bomPropertyName
  ) {
    const comment =
      plan.temporaryComment ||
      `FOSS-REMEDIATOR BOM FAMILY OVERRIDE (${plan.cveId || plan.packageKey}): cohesive override for ${plan.packageKey}`;
    pom = upsertPomProperty(pom, plan.bomPropertyName, plan.targetVersion, comment);
    fs.writeFileSync(pomPath, pom, 'utf8');
    const subUpdated = syncExplicitVersionsInDescendantModules(repoDir, groupId, artifactId, plan.targetVersion);
    return {
      applied: true,
      tier: 2,
      remediationMode: 'BOM_FAMILY_PROPERTY_OVERRIDE',
      propertyName: plan.bomPropertyName,
      changedFiles: ['pom.xml', ...subUpdated],
      summary: `Set cohesive BOM family property <${plan.bomPropertyName}>${plan.targetVersion}</${plan.bomPropertyName}> in pom.xml${subUpdated.length ? ` (and aligned explicit version in ${subUpdated.join(', ')})` : ''}`
    };
  }

  // Cohesive family atomic <dependencyManagement> pins (for non-BOM families like Tomcat/Logback when parent uses IMPORTED_BOM or literal DM)
  if (
    plan.action === 'UPDATE_VERSION' &&
    plan.overrideMode === 'COHESIVE_FAMILY_ATOMIC_DM_PINS' &&
    plan.targetVersion
  ) {
    const artifactsToPin = Array.from(
      new Set([plan.packageKey, ...(plan.atomicFamilyArtifacts || [])].filter((k) => k && String(k).includes(':')))
    );
    const tagComment =
      plan.temporaryComment ||
      `FOSS-TACTICAL-OVERRIDE (${plan.cveId || plan.packageKey}): atomic cohesive family pin — remove once parent upgrades`;
    const entries = [];
    for (const artKey of artifactsToPin) {
      const [ag, aa] = artKey.split(':');
      entries.push(
        `      <!-- ${tagComment} -->\n      <dependency>\n        <groupId>${ag}</groupId>\n        <artifactId>${aa}</artifactId>\n        <version>${plan.targetVersion}</version>\n      </dependency>`
      );
    }
    const blockXml = entries.join('\n');
    if (/<dependencyManagement>[\s\S]*?<dependencies>/.test(pom)) {
      pom = pom.replace(/(<dependencyManagement>[\s\S]*?<dependencies>)/, `$1\n${blockXml}`);
    } else if (/<dependencies>/.test(pom)) {
      pom = pom.replace(
        /<dependencies>/,
        `<dependencyManagement>\n    <dependencies>\n${blockXml}\n    </dependencies>\n  </dependencyManagement>\n  <dependencies>`
      );
    } else {
      pom = pom.replace(
        /<\/project>/,
        `  <dependencyManagement>\n    <dependencies>\n${blockXml}\n    </dependencies>\n  </dependencyManagement>\n</project>`
      );
    }
    fs.writeFileSync(pomPath, pom, 'utf8');
    const subUpdated = syncExplicitVersionsInDescendantModules(repoDir, groupId, artifactId, plan.targetVersion);
    return {
      applied: true,
      tier: 2,
      remediationMode: 'COHESIVE_FAMILY_ATOMIC_DM_PINS',
      pinnedArtifacts: artifactsToPin,
      changedFiles: ['pom.xml', ...subUpdated],
      summary: `Atomically pinned ${artifactsToPin.length} cohesive sibling artifact(s) to ${plan.targetVersion} at top of <dependencyManagement> in pom.xml${subUpdated.length ? ` (and aligned explicit version in ${subUpdated.join(', ')})` : ''}`
    };
  }

  // Cohesive BOM family import override placed at the TOP of <dependencyManagement><dependencies>
  if (
    plan.action === 'UPDATE_VERSION' &&
    plan.overrideMode === 'BOM_FAMILY_IMPORT_OVERRIDE' &&
    plan.familyBom?.group &&
    plan.familyBom?.artifact &&
    plan.targetVersion
  ) {
    const commentLine = plan.temporaryComment
      ? `      <!-- ${plan.temporaryComment} -->\n`
      : `      <!-- FOSS-REMEDIATOR BOM FAMILY IMPORT (${plan.cveId || plan.packageKey}) -->\n`;
    const bomDep = `${commentLine}      <dependency>\n        <groupId>${plan.familyBom.group}</groupId>\n        <artifactId>${plan.familyBom.artifact}</artifactId>\n        <version>${plan.targetVersion}</version>\n        <type>pom</type>\n        <scope>import</scope>\n      </dependency>`;
    if (/<dependencyManagement>[\s\S]*?<dependencies>/.test(pom)) {
      pom = pom.replace(/(<dependencyManagement>[\s\S]*?<dependencies>)/, `$1\n${bomDep}`);
    } else if (/<dependencies>/.test(pom)) {
      pom = pom.replace(
        /<dependencies>/,
        `<dependencyManagement>\n    <dependencies>\n${bomDep}\n    </dependencies>\n  </dependencyManagement>\n  <dependencies>`
      );
    } else {
      pom = pom.replace(
        /<\/project>/,
        `  <dependencyManagement>\n    <dependencies>\n${bomDep}\n    </dependencies>\n  </dependencyManagement>\n</project>`
      );
    }
    fs.writeFileSync(pomPath, pom, 'utf8');
    const subUpdated = syncExplicitVersionsInDescendantModules(repoDir, groupId, artifactId, plan.targetVersion);
    return {
      applied: true,
      tier: 2,
      remediationMode: 'BOM_FAMILY_IMPORT_OVERRIDE',
      changedFiles: ['pom.xml', ...subUpdated],
      summary: `Imported cohesive family BOM ${plan.familyBom.group}:${plan.familyBom.artifact}@${plan.targetVersion} at top of <dependencyManagement> in pom.xml${subUpdated.length ? ` (and aligned explicit version in ${subUpdated.join(', ')})` : ''}`
    };
  }

  if (plan.action === 'UPDATE_VERSION' && plan.targetVersion) {
    // Scope search outside comments & <build><plugins> so plugin dependencies are never mis-edited!
    const withoutCommentsAndBuild = maskXmlSections(pom, ['build']);
    let matchedBlock = null;
    for (const m of withoutCommentsAndBuild.matchAll(/<dependency>[\s\S]*?<\/dependency>/g)) {
      const candidate = pom.slice(m.index, m.index + m[0].length);
      const g = candidate.match(/<groupId>([^<]+)<\/groupId>/)?.[1]?.trim();
      const a = candidate.match(/<artifactId>([^<]+)<\/artifactId>/)?.[1]?.trim();
      if (g === groupId && a === artifactId) {
        matchedBlock = { start: m.index, end: m.index + m[0].length, text: candidate };
        break;
      }
    }
    if (!matchedBlock) {
      // Transitive dependency: upsert minimally at TOP of <dependencyManagement><dependencies> (never creating duplicate blocks!)
      const commentLine = plan.temporaryComment ? `      <!-- ${plan.temporaryComment} -->\n` : '';
      const depEntry = `${commentLine}      <dependency>\n        <groupId>${groupId}</groupId>\n        <artifactId>${artifactId}</artifactId>\n        <version>${plan.targetVersion}</version>\n      </dependency>`;
      if (/<dependencyManagement>[\s\S]*?<dependencies>/.test(pom)) {
        pom = pom.replace(
          /(<dependencyManagement>[\s\S]*?<dependencies>)/,
          `$1\n${depEntry}`
        );
      } else if (/<dependencyManagement>\s*<\/dependencyManagement>/.test(pom)) {
        pom = pom.replace(
          /<dependencyManagement>\s*<\/dependencyManagement>/,
          `<dependencyManagement>\n    <dependencies>\n${depEntry}\n    </dependencies>\n  </dependencyManagement>`
        );
      } else if (/<dependencies>/.test(pom)) {
        pom = pom.replace(
          /<dependencies>/,
          `<dependencyManagement>\n    <dependencies>\n${depEntry}\n    </dependencies>\n  </dependencyManagement>\n  <dependencies>`
        );
      } else {
        pom = pom.replace(
          /<\/project>/,
          `  <dependencyManagement>\n    <dependencies>\n${depEntry}\n    </dependencies>\n  </dependencyManagement>\n</project>`
        );
      }
      fs.writeFileSync(pomPath, pom, 'utf8');
      const subUpdated = syncExplicitVersionsInDescendantModules(repoDir, groupId, artifactId, plan.targetVersion);
      return {
        applied: true,
        tier: 2,
        remediationMode: 'TRANSITIVE_DEPENDENCY_MANAGEMENT',
        changedFiles: ['pom.xml', ...subUpdated],
        summary: `Pinned ${plan.packageKey} to ${plan.targetVersion} via <dependencyManagement> in pom.xml${subUpdated.length ? ` (and aligned explicit version in ${subUpdated.join(', ')})` : ''}`
      };
    }
    const block = matchedBlock.text;
    const verMatch = block.match(/<version>([^<]+)<\/version>/);
    if (!verMatch) {
      // BOM-managed dependency without explicit <version>: insert explicit <version> tag cleanly
      const updatedBlock = block.replace(/<\/artifactId>/, `</artifactId>\n      <version>${plan.targetVersion}</version>`);
      pom = pom.slice(0, matchedBlock.start) + updatedBlock + pom.slice(matchedBlock.end);
      fs.writeFileSync(pomPath, pom, 'utf8');
      const subUpdated = syncExplicitVersionsInDescendantModules(repoDir, groupId, artifactId, plan.targetVersion);
      return {
        applied: true,
        tier: 2,
        remediationMode: 'BOM_EXPLICIT_VERSION_PIN',
        changedFiles: ['pom.xml', ...subUpdated],
        summary: `Pinned BOM-managed ${plan.packageKey} to ${plan.targetVersion} in pom.xml${subUpdated.length ? ` (and aligned ${subUpdated.join(', ')})` : ''}`
      };
    }
    const currentExpr = verMatch[1].trim();
    const propMatch = currentExpr.match(/^\$\{([^}]+)\}$/);
    if (propMatch) {
      const propName = propMatch[1];
      const propRe = new RegExp(`(<${propName.replace(/\./g, '\\.')}>)([^<]+)(</${propName.replace(/\./g, '\\.')}>)`);
      if (propRe.test(pom)) {
        pom = pom.replace(propRe, `$1${plan.targetVersion}$3`);
      } else if (/<properties>/.test(pom)) {
        pom = pom.replace(/<\/properties>/, `    <${propName}>${plan.targetVersion}</${propName}>\n    </properties>`);
      } else {
        pom = pom.replace(/<dependencies>/, `<properties>\n        <${propName}>${plan.targetVersion}</${propName}>\n    </properties>\n\n    <dependencies>`);
      }
    } else {
      const updatedBlock = block.replace(/(<version>)([^<]+)(<\/version>)/, `$1${plan.targetVersion}$3`);
      pom = pom.slice(0, matchedBlock.start) + updatedBlock + pom.slice(matchedBlock.end);
    }
    fs.writeFileSync(pomPath, pom, 'utf8');
    const subUpdated = syncExplicitVersionsInDescendantModules(repoDir, groupId, artifactId, plan.targetVersion);
    return {
      applied: true,
      tier: 2,
      remediationMode: 'DIRECT_VERSION_UPDATE',
      changedFiles: ['pom.xml', ...subUpdated],
      summary: `Updated ${plan.packageKey} to ${plan.targetVersion} in pom.xml${subUpdated.length ? ` (and aligned ${subUpdated.join(', ')})` : ''}`
    };
  }

  return { applied: false, tier: null, changedFiles: [], summary: `Unsupported manifest action: ${plan.action}` };
}

export async function verify(
  repoDir,
  {
    verifyExploits = true,
    clean = false,
    compileOnly = false,
    skipQualityPlugins = false,
    offline = false,
    reuseForks = true,
    installPomOverlay = false,
    localRepoPrefix = null,
    activeWorkers = 1,
    runtimeEnv = null,
    extraMavenArgs = null,
    signal = null,
    timeoutMs = null
  } = {}
) {
  // POM-only Parent BOM fast-path (<2s): validate + install -N into run-scoped Split Local Repo overlay
  // so downstream Wave 1 consumers compile & pass real `mvn test` against the patched corporate parent POM!
  if (isPomOnlyParentRepo(repoDir)) {
    const pomGoals = installPomOverlay ? ['-B', 'validate', 'install', '-N'] : ['-B', 'validate'];
    const run = await runMaven(repoDir, pomGoals, 'verify-pom-only', {
      signal,
      timeoutMs: timeoutMs != null ? Math.min(timeoutMs, 180_000) : 180_000,
      activeWorkers,
      localRepoPrefix,
      runtimeEnv,
      extraMavenArgs
    });
    return {
      compiled: run.ok,
      testsPassed: run.ok,
      exploitBlocked: run.ok && verifyExploits,
      pomOnlyFastPath: true,
      timedOut: Boolean(run.timedOut),
      exitCode: run.exitCode,
      earlyAborted: run.earlyAborted,
      earlyAbortMatch: run.earlyAbortMatch,
      digest: run.digest
    };
  }

  const goals = clean ? ['clean', compileOnly ? 'test-compile' : 'test'] : [compileOnly ? 'test-compile' : 'test'];
  const args = ['-B', ...goals];
  if (verifyExploits && !compileOnly) {
    args.push('-Dfoss.verify.exploits=true');
  }
  const run = await runMaven(repoDir, args, compileOnly ? 'verify-compile' : 'verify', {
    signal,
    timeoutMs,
    activeWorkers,
    localRepoPrefix,
    skipQualityPlugins,
    offline,
    reuseForks,
    runtimeEnv,
    extraMavenArgs
  });
  const combinedOut = `${run.stdout || ''}\n${run.stderr || ''}\n${run.digest?.summaryLines?.join('\n') || ''}`;
  const testsRunMatches = Array.from(combinedOut.matchAll(/Tests run:\s*(\d+)/gi));
  const totalTestsRun = testsRunMatches.reduce((acc, m) => acc + Number(m[1] || 0), 0);
  const explicitlyZeroTests = /\bNo tests to run\b/i.test(combinedOut) || (testsRunMatches.length > 0 && totalTestsRun === 0);
  const testDirExists = fs.existsSync(path.join(repoDir, 'src', 'test'));
  const hasExploitTests =
    verifyExploits &&
    testDirExists &&
    collectJavaFiles(path.join(repoDir, 'src', 'test')).some((f) => {
      try {
        return /foss\.verify\.exploits|FOSS_VERIFY_EXPLOITS/i.test(fs.readFileSync(f, 'utf8'));
      } catch {
        return false;
      }
    });
  return {
    compiled: run.ok,
    testsPassed: compileOnly ? false : run.ok && !explicitlyZeroTests,
    testsExecuted: totalTestsRun,
    exploitBlocked: !compileOnly && run.ok && !explicitlyZeroTests && hasExploitTests,
    timedOut: Boolean(run.timedOut),
    exitCode: run.exitCode,
    earlyAborted: run.earlyAborted,
    earlyAbortMatch: run.earlyAbortMatch,
    digest: run.digest
  };
}
