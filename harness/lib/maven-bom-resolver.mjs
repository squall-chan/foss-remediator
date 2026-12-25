import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { compareVersions, evaluateEolHorizon, parseVersion } from './sca-normalizer.mjs';
import { fetchMavenPomFromRegistries, queryNexusAvailableVersions } from './nexus-registry.mjs';

const OSS_PARENT_GROUP_PREFIXES = [
  'org.springframework.boot',
  'org.springframework.cloud',
  'org.springframework',
  'io.quarkus',
  'io.micronaut',
  'org.apache.camel',
  'org.apache.maven',
  'org.apache.logging.log4j',
  'io.dropwizard',
  'org.eclipse.jetty',
  'org.wildfly',
  'org.jboss',
  'com.fasterxml.jackson',
  'io.netty',
  'org.junit',
  'io.grpc',
  'software.amazon.awssdk',
  'com.google.cloud'
];

/**
 * Cohesive Maven/Spring Boot dependency families.
 * Overriding a single artifact inside a cohesive family causes runtime NoSuchMethodError / version skew;
 * always override the entire family atomically via its Spring Boot property or family BOM.
 */
export const COHESIVE_BOM_FAMILIES = [
  {
    id: 'jackson',
    label: 'Jackson JSON/XML Family',
    match: (group, artifact) => group.startsWith('com.fasterxml.jackson'),
    springBootProperty: 'jackson-bom.version',
    familyBom: { group: 'com.fasterxml.jackson', artifact: 'jackson-bom' }
  },
  {
    id: 'netty',
    label: 'Netty Network Stack',
    match: (group, artifact) => group === 'io.netty' && artifact.startsWith('netty-'),
    springBootProperty: 'netty.version',
    familyBom: { group: 'io.netty', artifact: 'netty-bom' }
  },
  {
    id: 'spring-framework',
    label: 'Spring Framework Core/Web Family',
    match: (group, artifact) => group === 'org.springframework' && artifact.startsWith('spring-'),
    springBootProperty: 'spring-framework.version',
    familyBom: { group: 'org.springframework', artifact: 'spring-framework-bom' }
  },
  {
    id: 'spring-security',
    label: 'Spring Security Family',
    match: (group) => group === 'org.springframework.security',
    springBootProperty: 'spring-security.version',
    familyBom: { group: 'org.springframework.security', artifact: 'spring-security-bom' }
  },
  {
    id: 'tomcat',
    label: 'Apache Tomcat Embedded Family',
    match: (group) => group === 'org.apache.tomcat.embed' || group === 'org.apache.tomcat',
    springBootProperty: 'tomcat.version',
    familyBom: null
  },
  {
    id: 'logback',
    label: 'Logback Logging Family',
    match: (group) => group === 'ch.qos.logback',
    springBootProperty: 'logback.version',
    familyBom: null
  },
  {
    id: 'log4j2',
    label: 'Apache Log4j 2 Family',
    match: (group) => group === 'org.apache.logging.log4j',
    springBootProperty: 'log4j2.version',
    familyBom: { group: 'org.apache.logging.log4j', artifact: 'log4j-bom' }
  },
  {
    id: 'slf4j',
    label: 'SLF4J API Family',
    match: (group) => group === 'org.slf4j',
    springBootProperty: 'slf4j.version',
    familyBom: null
  },
  {
    id: 'snakeyaml',
    label: 'SnakeYAML',
    match: (group, artifact) => group === 'org.yaml' && artifact === 'snakeyaml',
    springBootProperty: 'snakeyaml.version',
    familyBom: null
  },
  {
    id: 'hibernate',
    label: 'Hibernate ORM Family',
    match: (group) => group === 'org.hibernate.orm' || group === 'org.hibernate',
    springBootProperty: 'hibernate.version',
    familyBom: null
  },
  {
    id: 'jetty',
    label: 'Eclipse Jetty Family',
    match: (group) => group.startsWith('org.eclipse.jetty'),
    springBootProperty: 'jetty.version',
    familyBom: { group: 'org.eclipse.jetty', artifact: 'jetty-bom' }
  },
  {
    id: 'undertow',
    label: 'Undertow Server Family',
    match: (group) => group === 'io.undertow',
    springBootProperty: 'undertow.version',
    familyBom: null
  }
];

/**
 * Offline-safe baseline BOM version matrix for Spring Boot managed families when `mvn dependency:tree`
 * cannot run in air-gapped/static mode. Can be extended with custom corporate parent mappings via
 * `<FOSS_CATALOG_DIR>/bom-matrix.json` or `<repo>/.foss-remediator/bom-matrix.json`.
 */
export const DEFAULT_BOM_MANAGED_MATRIX = {
  'org.springframework.boot:spring-boot-starter-parent': {
    '2.7.18': {
      'org.springframework:spring-web': '5.3.31',
      'org.springframework:spring-webmvc': '5.3.31',
      'org.springframework:spring-core': '5.3.31',
      'org.springframework.security:spring-security-web': '5.7.11',
      'org.apache.tomcat.embed:tomcat-embed-core': '9.0.83',
      'com.fasterxml.jackson.core:jackson-databind': '2.13.5',
      'org.yaml:snakeyaml': '1.30',
      'ch.qos.logback:logback-classic': '1.2.12',
      'io.netty:netty-codec-http': '4.1.101.Final'
    },
    '3.2.5': {
      'org.springframework:spring-web': '6.1.6',
      'org.springframework:spring-webmvc': '6.1.6',
      'org.springframework:spring-core': '6.1.6',
      'org.springframework.security:spring-security-web': '6.2.4',
      'org.apache.tomcat.embed:tomcat-embed-core': '10.1.20',
      'com.fasterxml.jackson.core:jackson-databind': '2.15.4',
      'org.yaml:snakeyaml': '2.2',
      'ch.qos.logback:logback-classic': '1.4.14',
      'io.netty:netty-codec-http': '4.1.109.Final'
    },
    '3.2.12': {
      'org.springframework:spring-web': '6.1.15',
      'org.springframework:spring-webmvc': '6.1.15',
      'org.springframework:spring-core': '6.1.15',
      'org.springframework.security:spring-security-web': '6.2.8',
      'org.apache.tomcat.embed:tomcat-embed-core': '10.1.33',
      'com.fasterxml.jackson.core:jackson-databind': '2.15.4',
      'org.yaml:snakeyaml': '2.2',
      'ch.qos.logback:logback-classic': '1.4.14',
      'io.netty:netty-codec-http': '4.1.115.Final'
    },
    '3.5.3': {
      'org.springframework:spring-web': '6.2.8',
      'org.springframework:spring-webmvc': '6.2.8',
      'org.springframework:spring-core': '6.2.8',
      'org.springframework.security:spring-security-web': '6.5.1',
      'org.apache.tomcat.embed:tomcat-embed-core': '10.1.42',
      'com.fasterxml.jackson.core:jackson-databind': '2.19.1',
      'org.yaml:snakeyaml': '2.4',
      'ch.qos.logback:logback-classic': '1.5.18',
      'io.netty:netty-codec-http': '4.1.122.Final'
    },
    '3.5.6': {
      'org.springframework:spring-web': '6.2.11',
      'org.springframework:spring-webmvc': '6.2.11',
      'org.springframework:spring-core': '6.2.11',
      'org.springframework.security:spring-security-web': '6.5.5',
      'org.apache.tomcat.embed:tomcat-embed-core': '10.1.46',
      'com.fasterxml.jackson.core:jackson-databind': '2.19.2',
      'org.yaml:snakeyaml': '2.4',
      'ch.qos.logback:logback-classic': '1.5.18',
      'io.netty:netty-codec-http': '4.1.127.Final'
    }
  }
};
DEFAULT_BOM_MANAGED_MATRIX['org.springframework.boot:spring-boot-dependencies'] =
  DEFAULT_BOM_MANAGED_MATRIX['org.springframework.boot:spring-boot-starter-parent'];

function stripXmlComments(xml) {
  return String(xml || '').replace(/<!--[\s\S]*?-->/g, '');
}

function resolveProp(val, props) {
  if (!val) return val;
  return String(val).replace(/\$\{([^}]+)\}/g, (_, k) => props[k] || `\${${k}}`);
}

function parseActiveByDefaultProfiles(cleanPom) {
  const props = {};
  const dmBlocks = [];
  const profilesMatch = cleanPom.match(/<profiles>([\s\S]*?)<\/profiles>/);
  if (!profilesMatch) return { props, dmBlocks };
  for (const pm of profilesMatch[1].matchAll(/<profile>([\s\S]*?)<\/profile>/g)) {
    const block = pm[1];
    if (!/<activation>[\s\S]*?<activeByDefault>\s*true\s*<\/activeByDefault>[\s\S]*?<\/activation>/i.test(block)) {
      continue;
    }
    const pBlock = block.match(/<properties>([\s\S]*?)<\/properties>/);
    if (pBlock) {
      for (const m of pBlock[1].matchAll(/<([a-zA-Z0-9._-]+)>([^<]+)<\/\1>/g)) {
        props[m[1]] = m[2].trim();
      }
    }
    const dmBlock = block.match(/<dependencyManagement>([\s\S]*?)<\/dependencyManagement>/);
    if (dmBlock) dmBlocks.push(dmBlock[1]);
  }
  return { props, dmBlocks };
}

function parsePropertiesBlock(cleanPom) {
  const props = {};
  const withoutProfiles = cleanPom.replace(/<profiles>[\s\S]*?<\/profiles>/g, '');
  const propBlock = withoutProfiles.match(/<properties>([\s\S]*?)<\/properties>/);
  if (propBlock) {
    for (const m of propBlock[1].matchAll(/<([a-zA-Z0-9._-]+)>([^<]+)<\/\1>/g)) {
      props[m[1]] = m[2].trim();
    }
  }
  const activeProfiles = parseActiveByDefaultProfiles(cleanPom);
  return { ...props, ...activeProfiles.props };
}

function extractDependencyManagementBlocks(cleanPom) {
  const blocks = [];
  const withoutProfiles = cleanPom.replace(/<profiles>[\s\S]*?<\/profiles>/g, '');
  const mainDm = withoutProfiles.match(/<dependencyManagement>([\s\S]*?)<\/dependencyManagement>/);
  if (mainDm) blocks.push(mainDm[1]);
  const activeProfiles = parseActiveByDefaultProfiles(cleanPom);
  blocks.push(...activeProfiles.dmBlocks);
  return blocks;
}

function parseParentTagMeta(cleanPom, props = {}) {
  const parentMatch = cleanPom.match(/<parent>([\s\S]*?)<\/parent>/);
  if (!parentMatch) return null;
  const block = parentMatch[1];
  const groupId = block.match(/<groupId>([^<]+)<\/groupId>/)?.[1]?.trim() || null;
  const artifactId = block.match(/<artifactId>([^<]+)<\/artifactId>/)?.[1]?.trim() || null;
  const rawVersion = block.match(/<version>([^<]+)<\/version>/)?.[1]?.trim() || null;
  const hasEmptyRelPath = /<relativePath\s*\/>/.test(block) || /<relativePath>\s*<\/relativePath>/.test(block);
  const relPathMatch = block.match(/<relativePath>([^<]+)<\/relativePath>/);
  // Maven defaults relativePath to ../pom.xml when omitted, empty when explicitly <relativePath/>
  const relativePath = hasEmptyRelPath ? '' : relPathMatch ? relPathMatch[1].trim() : '../pom.xml';
  if (!groupId || !artifactId) return null;
  return {
    groupId,
    artifactId,
    packageKey: `${groupId}:${artifactId}`,
    rawVersion,
    version: resolveNestedProps(rawVersion || 'unknown', props),
    relativePath
  };
}

function tryLoadLocalRelativeParentPom(currentPomAbsPath, parentMeta, repoDir = null) {
  if (!currentPomAbsPath || !parentMeta?.relativePath || !parentMeta.groupId || !parentMeta.artifactId) {
    return null;
  }
  const candidate = path.resolve(path.dirname(currentPomAbsPath), parentMeta.relativePath);
  const resolvedPom =
    fs.existsSync(candidate) && fs.statSync(candidate).isDirectory()
      ? path.join(candidate, 'pom.xml')
      : candidate;
  if (!fs.existsSync(resolvedPom) || path.resolve(resolvedPom) === path.resolve(currentPomAbsPath)) {
    return null;
  }
  try {
    const xml = fs.readFileSync(resolvedPom, 'utf8');
    const clean = stripXmlComments(xml);
    const parentInCand = clean.match(/<parent>([\s\S]*?)<\/parent>/)?.[1] || '';
    const strippedTop = clean
      .replace(/<parent>[\s\S]*?<\/parent>/g, '')
      .replace(/<dependencyManagement>[\s\S]*?<\/dependencyManagement>/g, '')
      .replace(/<dependencies>[\s\S]*?<\/dependencies>/g, '')
      .replace(/<build>[\s\S]*?<\/build>/g, '')
      .replace(/<profiles>[\s\S]*?<\/profiles>/g, '');
    const candArtifact = strippedTop.match(/<artifactId>([^<]+)<\/artifactId>/)?.[1]?.trim() || null;
    const candGroup =
      strippedTop.match(/<groupId>([^<]+)<\/groupId>/)?.[1]?.trim() ||
      parentInCand.match(/<groupId>([^<]+)<\/groupId>/)?.[1]?.trim() ||
      null;
    if (candArtifact !== parentMeta.artifactId || (candGroup && candGroup !== parentMeta.groupId)) {
      return null;
    }
    const inRepo = Boolean(repoDir && path.resolve(resolvedPom).startsWith(path.resolve(repoDir)));
    return { xml, absPath: resolvedPom, inRepo };
  } catch {
    return null;
  }
}

export function classifyParentOwnership(groupId, { relativePath = null, repoDir = null, pomDir = null } = {}) {
  if (relativePath && relativePath.trim() !== '') {
    const base = pomDir || repoDir;
    if (base) {
      const candidate = path.resolve(base, relativePath.trim());
      const resolvedPom =
        fs.existsSync(candidate) && fs.statSync(candidate).isDirectory()
          ? path.join(candidate, 'pom.xml')
          : candidate;
      if (fs.existsSync(resolvedPom)) {
        if (!repoDir || path.resolve(resolvedPom).startsWith(path.resolve(repoDir))) {
          return 'IN_REPO';
        }
      }
    }
  }
  const g = String(groupId || '').toLowerCase();
  if (OSS_PARENT_GROUP_PREFIXES.some((p) => g === p || g.startsWith(`${p}.`))) {
    return 'OSS';
  }
  return 'CORPORATE';
}

export function resolveCohesiveBomFamily(packageKey) {
  const raw = String(packageKey || '').trim();
  if (!raw.includes(':')) return null;
  const [group, artifact] = raw.split(':');
  for (const fam of COHESIVE_BOM_FAMILIES) {
    if (fam.match(group, artifact)) {
      return fam;
    }
  }
  return null;
}

function parseJavaMajorVersion(props) {
  const raw =
    props['java.version'] ||
    props['maven.compiler.release'] ||
    props['maven.compiler.source'] ||
    props['maven.compiler.target'] ||
    null;
  if (!raw) return null;
  const cleaned = String(raw).trim();
  if (cleaned.startsWith('1.')) {
    const n = Number.parseInt(cleaned.split('.')[1], 10);
    return Number.isNaN(n) ? null : n;
  }
  const n = Number.parseInt(cleaned.split('.')[0], 10);
  return Number.isNaN(n) ? null : n;
}

/**
 * Parses `<parent>`, `<properties>`, `<dependencyManagement>` (both `<scope>import</scope>` BOMs
 * and explicit managed overrides), `<modules>`, and Java version from a Maven `pom.xml`.
 */
export function parsePomHierarchy(pomText, { repoDir = null, pomPath = 'pom.xml' } = {}) {
  const cleanPom = stripXmlComments(pomText);
  const properties = parsePropertiesBlock(cleanPom);
  const pomDir = repoDir ? path.dirname(path.resolve(repoDir, pomPath)) : null;

  // 1. Parse <parent>
  let parent = null;
  const parentMatch = cleanPom.match(/<parent>([\s\S]*?)<\/parent>/);
  if (parentMatch) {
    const block = parentMatch[1];
    const groupId = block.match(/<groupId>([^<]+)<\/groupId>/)?.[1]?.trim() || null;
    const artifactId = block.match(/<artifactId>([^<]+)<\/artifactId>/)?.[1]?.trim() || null;
    const rawVersion = block.match(/<version>([^<]+)<\/version>/)?.[1]?.trim() || null;
    const hasEmptyRelPath = /<relativePath\s*\/>/.test(block) || /<relativePath>\s*<\/relativePath>/.test(block);
    const relPathMatch = block.match(/<relativePath>([^<]+)<\/relativePath>/);
    // Maven defaults relativePath to ../pom.xml when omitted, empty when explicitly <relativePath/>
    const relativePath = hasEmptyRelPath ? '' : relPathMatch ? relPathMatch[1].trim() : '../pom.xml';
    if (groupId && artifactId) {
      const version = resolveProp(rawVersion || 'unknown', properties);
      const ownership = classifyParentOwnership(groupId, { relativePath, repoDir, pomDir });
      parent = {
        group: groupId,
        name: artifactId,
        packageKey: `${groupId}:${artifactId}`,
        version,
        rawVersion,
        relativePath,
        role: 'PARENT_POM',
        ownership,
        purl: `pkg:maven/${groupId}/${artifactId}@${version}`
      };
    }
  }

  // 2. Parse <dependencyManagement> BOM imports & explicit managed overrides
  const importedBoms = [];
  const managedOverrides = [];
  const dmMatch = cleanPom.match(/<dependencyManagement>([\s\S]*?)<\/dependencyManagement>/);
  if (dmMatch) {
    for (const m of dmMatch[1].matchAll(/<dependency>([\s\S]*?)<\/dependency>/g)) {
      const block = m[1];
      const groupId = block.match(/<groupId>([^<]+)<\/groupId>/)?.[1]?.trim();
      const artifactId = block.match(/<artifactId>([^<]+)<\/artifactId>/)?.[1]?.trim();
      const rawVersion = block.match(/<version>([^<]+)<\/version>/)?.[1]?.trim() || null;
      const type = block.match(/<type>([^<]+)<\/type>/)?.[1]?.trim() || 'jar';
      const scope = block.match(/<scope>([^<]+)<\/scope>/)?.[1]?.trim() || 'compile';
      if (!groupId || !artifactId) continue;
      const propMatch = rawVersion ? rawVersion.match(/^\$\{([^}]+)\}$/) : null;
      const version = resolveProp(rawVersion || 'managed', properties);
      const entry = {
        group: groupId,
        name: artifactId,
        packageKey: `${groupId}:${artifactId}`,
        version,
        rawVersion,
        propName: propMatch ? propMatch[1] : null,
        type,
        scope,
        purl: `pkg:maven/${groupId}/${artifactId}@${version}`
      };
      if (type === 'pom' && scope === 'import') {
        importedBoms.push({
          ...entry,
          role: 'IMPORTED_BOM',
          ownership: classifyParentOwnership(groupId, { repoDir, pomDir })
        });
      } else {
        managedOverrides.push({
          ...entry,
          role: 'MANAGED_OVERRIDE'
        });
      }
    }
  }

  // 3. Parse <modules> (for multi-module reactor POMs)
  const modules = [];
  const modMatch = cleanPom.match(/<modules>([\s\S]*?)<\/modules>/);
  if (modMatch) {
    for (const m of modMatch[1].matchAll(/<module>([^<]+)<\/module>/g)) {
      modules.push(m[1].trim());
    }
  }

  // 4. Parse project own GAV (outside <parent>, <dependencies>, <dependencyManagement>, <build>)
  const strippedTop = cleanPom
    .replace(/<parent>[\s\S]*?<\/parent>/g, '')
    .replace(/<dependencyManagement>[\s\S]*?<\/dependencyManagement>/g, '')
    .replace(/<dependencies>[\s\S]*?<\/dependencies>/g, '')
    .replace(/<build>[\s\S]*?<\/build>/g, '');
  const project = {
    group: strippedTop.match(/<groupId>([^<]+)<\/groupId>/)?.[1]?.trim() || parent?.group || null,
    name: strippedTop.match(/<artifactId>([^<]+)<\/artifactId>/)?.[1]?.trim() || null,
    version: strippedTop.match(/<version>([^<]+)<\/version>/)?.[1]?.trim() || parent?.version || null,
    packaging: strippedTop.match(/<packaging>([^<]+)<\/packaging>/)?.[1]?.trim() || 'jar'
  };

  // 5. Inspect <properties> for Spring Boot / BOM version overrides (e.g., <snakeyaml.version>)
  const propertyOverrides = [];
  for (const [k, v] of Object.entries(properties)) {
    if (k.endsWith('.version') && k !== 'java.version' && k !== 'project.version') {
      const matchedFamily = COHESIVE_BOM_FAMILIES.find((f) => f.springBootProperty === k) || null;
      propertyOverrides.push({
        propertyName: k,
        version: v,
        familyId: matchedFamily?.id || null
      });
    }
  }

  const bomArtifacts = [...(parent ? [parent] : []), ...importedBoms];

  return {
    pomPath,
    project,
    parent,
    importedBoms,
    managedOverrides,
    propertyOverrides,
    properties,
    modules,
    isMultiModuleAggregator: modules.length > 0,
    javaVersion: parseJavaMajorVersion(properties),
    grandparents: [],
    bomArtifacts
  };
}

const _bomMatrixCache = new Map(); // cacheKey -> { mtimeSig, matrix }

/**
 * Loads optional custom corporate BOM version matrix overlays (`bom-matrix.json`) and merges
 * with the built-in Spring Boot BOM matrix (memoized by overlay mtime to avoid repeated deep copies!).
 */
export function loadBomManagedMatrix(overlayDir = null) {
  const envDir = process.env.FOSS_CATALOG_DIR || '';
  const dirs = [envDir, overlayDir].filter(Boolean);
  if (dirs.length === 0) return DEFAULT_BOM_MANAGED_MATRIX;

  const cacheKey = `${envDir}||${overlayDir || ''}`;
  const sigParts = [];
  const existingFiles = [];
  for (const dir of dirs) {
    const file = path.join(dir, 'bom-matrix.json');
    let m = -1;
    try {
      m = fs.statSync(file).mtimeMs;
    } catch {
      m = -1;
    }
    sigParts.push(String(m));
    if (m >= 0) existingFiles.push(file);
  }
  if (existingFiles.length === 0) return DEFAULT_BOM_MANAGED_MATRIX;

  const mtimeSig = sigParts.join('|');
  const cached = _bomMatrixCache.get(cacheKey);
  if (cached && cached.mtimeSig === mtimeSig) return cached.matrix;

  const merged = JSON.parse(JSON.stringify(DEFAULT_BOM_MANAGED_MATRIX));
  for (const file of existingFiles) {
    try {
      const custom = JSON.parse(fs.readFileSync(file, 'utf8'));
      for (const [bomKey, versions] of Object.entries(custom || {})) {
        merged[bomKey] = { ...(merged[bomKey] || {}), ...versions };
      }
    } catch {
      // Ignore malformed custom bom-matrix.json
    }
  }
  if (_bomMatrixCache.size > 32) _bomMatrixCache.clear();
  _bomMatrixCache.set(cacheKey, { mtimeSig, matrix: merged });
  return merged;
}

/**
 * Determines whether a CVE finding directly targets the repository's `<parent>` POM, an imported
 * BOM (`<scope>import</scope>`), or an inherited grandparent POM.
 */
export function matchFindingToBomRole(finding, bomGraph) {
  if (!bomGraph || !finding?.packageKey) {
    return { isBomOrParent: false, role: null, ownership: null, artifact: null };
  }
  const target = String(finding.packageKey).toLowerCase();
  if (bomGraph.parent && bomGraph.parent.packageKey.toLowerCase() === target) {
    return {
      isBomOrParent: true,
      role: 'PARENT_POM',
      ownership: bomGraph.parent.ownership,
      artifact: bomGraph.parent
    };
  }
  const matchedBom = (bomGraph.importedBoms || []).find((b) => b.packageKey.toLowerCase() === target);
  if (matchedBom) {
    return {
      isBomOrParent: true,
      role: 'IMPORTED_BOM',
      ownership: matchedBom.ownership,
      artifact: matchedBom
    };
  }
  const matchedGrand = (bomGraph.grandparents || []).find((g) => g.packageKey.toLowerCase() === target);
  if (matchedGrand) {
    return {
      isBomOrParent: true,
      role: 'GRANDPARENT_POM',
      ownership: matchedGrand.ownership || 'OSS',
      artifact: matchedGrand
    };
  }
  return { isBomOrParent: false, role: null, ownership: null, artifact: null };
}

/**
 * Infers the active Spring Boot major line (2, 3, 4, ...) from `<parent>`, imported BOMs,
 * grandparents, or installed `spring-boot-starter-*` components.
 */
export function detectSpringBootLine(bomGraph, components = []) {
  const candidates = [
    bomGraph?.parent,
    ...(bomGraph?.importedBoms || []),
    ...(bomGraph?.grandparents || []),
    ...(components || []).map((c) => ({
      packageKey: c.group ? `${c.group}:${c.name}` : c.name,
      version: c.version
    }))
  ].filter(Boolean);

  for (const c of candidates) {
    const k = String(c.packageKey || '').toLowerCase();
    if (
      (k.startsWith('org.springframework.boot:spring-boot-starter-parent') ||
        k.startsWith('org.springframework.boot:spring-boot-dependencies') ||
        k === 'org.springframework.boot:spring-boot' ||
        k.startsWith('org.springframework.boot:spring-boot-starter')) &&
      c.version &&
      c.version !== 'managed' &&
      c.version !== 'unknown'
    ) {
      const parsed = parseVersion(c.version);
      if (parsed.major > 0) {
        return { major: parsed.major, minor: parsed.minor, version: c.version, source: c.packageKey };
      }
    }
  }
  return null;
}

/**
 * Compatibility-Boundary Gate:
 * When the `<parent>` POM is locked (Major Track D or unpatched Corporate Track E), verifies
 * whether a tactical child library override is binary/JVM/Jakarta-compatible with the active parent.
 */
export function evaluateParentCompatibilityBoundary({
  bomGraph,
  effectiveModel = null,
  components = [],
  childPackageKey,
  targetVersion,
  lockedParent = null
}) {
  const pkg = String(childPackageKey || '').trim();
  const [group = '', artifact = ''] = pkg.includes(':') ? pkg.split(':') : [pkg, ''];
  const family = resolveCohesiveBomFamily(pkg);
  const targetParsed = targetVersion ? parseVersion(targetVersion) : null;
  const bootLine = effectiveModel?.effectiveSpringBootLine || detectSpringBootLine(bomGraph, components);
  const javaVersion = effectiveModel?.effectiveJavaVersion ?? bomGraph?.javaVersion ?? null;

  const isSpringBoot2 = bootLine?.major === 2;
  const isLegacyJdk = javaVersion != null && javaVersion < 17;

  if (targetParsed) {
    // Spring Boot 2.x (javax.* / Java 8-11) hard compatibility boundaries
    if (isSpringBoot2 || isLegacyJdk) {
      if (group === 'org.springframework' && artifact.startsWith('spring-') && targetParsed.major >= 6) {
        return {
          compatible: false,
          reason: `Cannot tactically pin ${pkg}@${targetVersion} on ${isSpringBoot2 ? `Spring Boot ${bootLine.version} (javax.*)` : `Java ${javaVersion}`}: Spring Framework 6+ requires Jakarta EE 9+ and Java 17+. Bundle under Parent BOM major upgrade.`,
          requiredParentTrack: 'MAJOR_UPGRADE_DEEP_DIVE',
          family
        };
      }
      if (group === 'org.springframework.security' && targetParsed.major >= 6) {
        return {
          compatible: false,
          reason: `Cannot tactically pin ${pkg}@${targetVersion} on ${isSpringBoot2 ? `Spring Boot ${bootLine.version}` : `Java ${javaVersion}`}: Spring Security 6+ requires Spring Framework 6, Jakarta EE, and Java 17+. Bundle under Parent BOM major upgrade.`,
          requiredParentTrack: 'MAJOR_UPGRADE_DEEP_DIVE',
          family
        };
      }
      if ((group === 'org.apache.tomcat.embed' || group === 'org.apache.tomcat') && targetParsed.major >= 10) {
        return {
          compatible: false,
          reason: `Cannot tactically pin ${pkg}@${targetVersion} on ${isSpringBoot2 ? `Spring Boot ${bootLine.version} (javax.servlet)` : `Java ${javaVersion}`}: Tomcat 10+ uses jakarta.servlet (breaking binary incompatibility). Pin Tomcat 9.0.x or upgrade Parent BOM.`,
          requiredParentTrack: 'MAJOR_UPGRADE_DEEP_DIVE',
          family
        };
      }
      if (group === 'jakarta.servlet' && targetParsed.major >= 5 && isSpringBoot2) {
        return {
          compatible: false,
          reason: `Cannot tactically pin ${pkg}@${targetVersion} on Spring Boot ${bootLine.version}: Jakarta Servlet 5+ breaks javax.servlet runtime.`,
          requiredParentTrack: 'MAJOR_UPGRADE_DEEP_DIVE',
          family
        };
      }
      if (group === 'ch.qos.logback' && (targetParsed.major > 1 || (targetParsed.major === 1 && targetParsed.minor >= 4)) && isSpringBoot2) {
        return {
          compatible: false,
          reason: `Cannot tactically pin ${pkg}@${targetVersion} on Spring Boot ${bootLine.version}: Logback 1.4+ requires SLF4J 2.x and Jakarta/Java 11+, breaking Spring Boot 2.x logging SPI.`,
          requiredParentTrack: 'MAJOR_UPGRADE_DEEP_DIVE',
          family
        };
      }
      if ((group === 'org.hibernate.orm' || group === 'org.hibernate') && targetParsed.major >= 6 && isSpringBoot2) {
        return {
          compatible: false,
          reason: `Cannot tactically pin ${pkg}@${targetVersion} on Spring Boot ${bootLine.version}: Hibernate 6+ requires Jakarta Persistence 3.x.`,
          requiredParentTrack: 'MAJOR_UPGRADE_DEEP_DIVE',
          family
        };
      }
    }
  }

  // Precedence-Safe Override Mechanism Selection (fixes silent property override bug when parent IMPORTS a BOM!)
  const overrideDecision = selectSafeOverrideMechanism({
    bomGraph,
    effectiveModel,
    childPackageKey: pkg,
    components
  });

  return {
    compatible: true,
    reason: lockedParent
      ? `Binary-compatible tactical override while parent ${lockedParent.packageKey}@${lockedParent.version} awaits upgrade.`
      : null,
    requiredParentTrack: null,
    family,
    recommendedOverrideMode: overrideDecision.recommendedOverrideMode,
    recommendedProperty: overrideDecision.recommendedProperty,
    atomicFamilyArtifacts: overrideDecision.atomicFamilyArtifacts || [],
    precedenceOrigin: overrideDecision.precedenceOrigin || null,
    precedenceReason: overrideDecision.precedenceReason || null
  };
}

/**
 * Precedence-Safe Maven Override Mechanism Selector (0 LLM tokens):
 * Solves Maven Pitfall #1: overriding `<jackson-bom.version>` in a child POM ONLY works when
 * an ancestor `<parent>` directly binds `${jackson-bom.version}` in its `<dependencyManagement>`.
 * When a corporate parent IMPORTS `spring-boot-dependencies` (`<scope>import</scope>`) or pins a
 * literal version, child `<properties>` are silently ignored by Maven — so we emit a cohesive
 * family BOM import placed FIRST in child `<dependencyManagement>`, or atomic sibling DM pins.
 */
export function selectSafeOverrideMechanism({
  bomGraph = null,
  effectiveModel = null,
  childPackageKey,
  components = []
} = {}) {
  const pkg = String(childPackageKey || '').trim();
  const pkgLower = pkg.toLowerCase();
  const family = resolveCohesiveBomFamily(pkg);

  // Lookup exact managed origin from resolved N-level effective parent model
  let origin = null;
  if (effectiveModel?.managedOriginMap) {
    origin =
      effectiveModel.managedOriginMap[pkg] ||
      Object.entries(effectiveModel.managedOriginMap).find(([k]) => k.toLowerCase() === pkgLower)?.[1] ||
      null;
    if (!origin && family) {
      origin =
        Object.entries(effectiveModel.managedOriginMap).find(([k]) => resolveCohesiveBomFamily(k)?.id === family.id)?.[1] ||
        null;
    }
  }

  // Compute all present sibling artifacts in this cohesive family (for atomic non-BOM family pins like Tomcat/Logback)
  const atomicFamilyArtifacts = [];
  if (family && Array.isArray(components)) {
    const seen = new Set();
    for (const c of components) {
      const k = c.packageKey || (c.group && c.name ? `${c.group}:${c.name}` : null);
      if (k && resolveCohesiveBomFamily(k)?.id === family.id && !seen.has(k.toLowerCase())) {
        seen.add(k.toLowerCase());
        atomicFamilyArtifacts.push(k);
      }
    }
    if (!seen.has(pkgLower) && pkg.includes(':')) atomicFamilyArtifacts.unshift(pkg);
  }

  // Fail-closed Multi-Level Ancestor Guard:
  // When effective POM resolution actively resolved part of a multi-level `<parent>` chain (e.g. Level 1
  // corporate parent resolved, but Level 2+ ancestor XML is missing) OR an unresolved ancestor sits closer
  // than the declaring origin, NEVER gamble on a child `<properties>` override (an opaque ancestor could pin
  // a literal version or import a BOM). When zero XML was available at all (pure offline static mode), fall
  // through to Case C's well-known Spring Boot parent vs. imported BOM detection!
  const hasAnyResolvedAncestorXml = (effectiveModel?.ancestorChain || []).some((a) => a.xmlResolved);
  const unresolvedNonSpringBoot = (effectiveModel?.unresolvedAncestors || []).filter(
    (u) => !String(u.packageKey || '').toLowerCase().startsWith('org.springframework.boot:spring-boot-starter-parent')
  );
  const hasUnresolvedBetweenChildAndOrigin = Boolean(
    unresolvedNonSpringBoot.length > 0 &&
      (origin
        ? unresolvedNonSpringBoot.some((u) => origin.ancestorDepth != null && (u.depth ?? 1) < origin.ancestorDepth)
        : hasAnyResolvedAncestorXml ||
          unresolvedNonSpringBoot.some((u) => (u.depth ?? 1) >= 2 || u.ownership === 'CORPORATE'))
  );

  // Case A: Exact ancestor in the `<parent>` chain binds `${propName}` directly (`INHERITED_PROPERTY`)
  // OR via an ancestor `<parent>` BOM import property (`INHERITED_BOM_PROPERTY`, e.g. spring-boot-dependencies
  // importing `jackson-bom:${jackson-bom.version}`) AND no closer ancestor shadowed it with a literal/opaque BOM!
  if (
    !hasUnresolvedBetweenChildAndOrigin &&
    (origin?.originKind === 'INHERITED_PROPERTY' || origin?.originKind === 'INHERITED_BOM_PROPERTY') &&
    origin.propName
  ) {
    const depthLabel = origin.ancestorDepth != null ? ` (ancestor level ${origin.ancestorDepth})` : '';
    return {
      recommendedOverrideMode: 'BOM_FAMILY_PROPERTY_OVERRIDE',
      recommendedProperty: origin.propName,
      atomicFamilyArtifacts,
      precedenceOrigin: origin,
      precedenceReason: `Ancestor ${origin.declaredIn}${depthLabel} manages ${pkg} via ${origin.originKind} \${${origin.propName}} with no closer shadowing pin; overriding <${origin.propName}> in child <properties> is Maven-precedence safe.`
    };
  }

  // Case B: Parent/ancestor manages via opaque `<scope>import</scope>` BOM, literal `<version>` pin,
  // or unresolved intermediate parent -> child `<properties>` would be SILENTLY IGNORED!
  if (
    hasUnresolvedBetweenChildAndOrigin ||
    origin?.originKind === 'IMPORTED_BOM' ||
    origin?.originKind === 'PARENT_LITERAL_DM'
  ) {
    const shadowNote = hasUnresolvedBetweenChildAndOrigin
      ? `unresolved ancestor(s) (${(effectiveModel?.unresolvedAncestors || []).map((u) => `${u.packageKey}@${u.version}`).join(', ')})`
      : `${origin.originKind} (${origin.bomKey || origin.declaredIn}${origin.ancestorDepth != null ? ` at ancestor level ${origin.ancestorDepth}` : ''})`;
    if (family?.familyBom) {
      return {
        recommendedOverrideMode: 'BOM_FAMILY_IMPORT_OVERRIDE',
        recommendedProperty: null,
        atomicFamilyArtifacts,
        precedenceOrigin: origin,
        precedenceReason: `${pkg} is governed by ${shadowNote}; child <properties> overrides are unsafe/ignored across opaque BOMs, literal pins, or unresolved parents. Placing ${family.familyBom.group}:${family.familyBom.artifact} FIRST in child <dependencyManagement> guarantees Rank-1 Maven precedence without version skew.`
      };
    }
    if (family && atomicFamilyArtifacts.length > 1) {
      return {
        recommendedOverrideMode: 'COHESIVE_FAMILY_ATOMIC_DM_PINS',
        recommendedProperty: null,
        atomicFamilyArtifacts,
        precedenceOrigin: origin,
        precedenceReason: `${pkg} belongs to cohesive family ${family.label} (no standalone BOM) governed by ${shadowNote}; pinning all ${atomicFamilyArtifacts.length} sibling artifacts atomically in child <dependencyManagement> guarantees Rank-1 precedence without version skew.`
      };
    }
    return {
      recommendedOverrideMode: 'TRANSITIVE_DEPENDENCY_MANAGEMENT',
      recommendedProperty: null,
      atomicFamilyArtifacts,
      precedenceOrigin: origin,
      precedenceReason: `${pkg} is governed by ${shadowNote}; explicit Rank-1 entry in child <dependencyManagement> deterministically beats all ancestor parents and imported BOMs.`
    };
  }

  // Case C: Fallback when no N-level effectiveModel XML resolved an origin — distinguish `<parent>` Spring Boot inheritance vs. `<scope>import</scope>` BOM!
  const importsSpringBootBomDirectly = (bomGraph?.importedBoms || []).some((b) =>
    String(b.packageKey || '').toLowerCase().includes('spring-boot-dependencies')
  );
  const inheritsSpringBootParent = Boolean(
    bomGraph?.parent?.packageKey?.toLowerCase().includes('spring-boot') ||
      (bomGraph?.grandparents || []).some((g) => String(g.packageKey || '').toLowerCase().includes('spring-boot-starter-parent')) ||
      (!importsSpringBootBomDirectly && detectSpringBootLine(bomGraph, components))
  );
  const importsSpringBootBomOnly = !inheritsSpringBootParent && importsSpringBootBomDirectly;

  if (family?.springBootProperty && inheritsSpringBootParent) {
    return {
      recommendedOverrideMode: 'BOM_FAMILY_PROPERTY_OVERRIDE',
      recommendedProperty: family.springBootProperty,
      atomicFamilyArtifacts,
      precedenceOrigin: { originKind: 'INHERITED_PROPERTY', propName: family.springBootProperty, declaredIn: 'spring-boot-starter-parent' },
      precedenceReason: `Inherits spring-boot-starter-parent directly; overriding <${family.springBootProperty}> propagates cleanly across the ${family.label}.`
    };
  }
  if (family?.familyBom) {
    return {
      recommendedOverrideMode: 'BOM_FAMILY_IMPORT_OVERRIDE',
      recommendedProperty: null,
      atomicFamilyArtifacts,
      precedenceOrigin: importsSpringBootBomOnly
        ? { originKind: 'IMPORTED_BOM', bomKey: 'org.springframework.boot:spring-boot-dependencies' }
        : null,
      precedenceReason: importsSpringBootBomOnly
        ? `Imports spring-boot-dependencies as a BOM (not <parent> inheritance); placing ${family.familyBom.group}:${family.familyBom.artifact} FIRST in child <dependencyManagement> avoids silent property override failure.`
        : `Importing ${family.familyBom.group}:${family.familyBom.artifact} FIRST in <dependencyManagement> updates the entire ${family.label} atomically.`
    };
  }
  if (family && atomicFamilyArtifacts.length > 1) {
    return {
      recommendedOverrideMode: 'COHESIVE_FAMILY_ATOMIC_DM_PINS',
      recommendedProperty: null,
      atomicFamilyArtifacts,
      precedenceOrigin: null,
      precedenceReason: `Pinning all ${atomicFamilyArtifacts.length} siblings of ${family.label} atomically in <dependencyManagement> prevents version skew.`
    };
  }

  return {
    recommendedOverrideMode: 'TRANSITIVE_DEPENDENCY_MANAGEMENT',
    recommendedProperty: null,
    atomicFamilyArtifacts,
    precedenceOrigin: null,
    precedenceReason: `Explicit <dependencyManagement> pin in child pom.xml overrides transitive mediation deterministically.`
  };
}

const _localPomManagedCache = new Map();

function resolveNestedProps(val, props, depth = 0) {
  if (!val || depth > 5) return val;
  const out = String(val).replace(/\$\{([^}]+)\}/g, (_, k) => (props[k] != null ? props[k] : `\${${k}}`));
  if (out !== val && out.includes('${')) return resolveNestedProps(out, props, depth + 1);
  return out;
}

/**
 * Recursively resolves `<dependencyManagement>` managed versions directly from a locally installed
 * Parent POM / BOM inside `~/.m2/repository` using the full 2-phase closest-first N-level Maven
 * inheritance resolver (`maxDepth = 12`, handling arbitrarily deep multi-level corporate parents,
 * intermediate property overrides, `<activeByDefault>` profiles, and `<scope>import</scope>` BOMs at 0 LLM tokens).
 */
export function resolveManagedVersionsFromLocalPom(
  packageKey,
  version,
  { m2RepoDir = process.env.MAVEN_REPO_LOCAL || path.join(os.homedir(), '.m2', 'repository'), maxDepth = 12 } = {}
) {
  if (!packageKey || !version || !String(packageKey).includes(':')) return null;
  const cacheKey = `${m2RepoDir}::${packageKey}@${version}`;
  if (_localPomManagedCache.has(cacheKey)) return _localPomManagedCache.get(cacheKey);

  const model = resolveEffectivePomChain(
    {
      parent: {
        packageKey,
        version,
        ownership: classifyParentOwnership(packageKey.split(':')[0]),
        role: 'PARENT_POM'
      },
      importedBoms: [],
      properties: {}
    },
    { m2RepoDir, maxDepth }
  );
  const finalMap = Object.keys(model.effectiveManagedVersions || {}).length > 0 ? model.effectiveManagedVersions : null;
  _localPomManagedCache.set(cacheKey, finalMap);
  return finalMap;
}

/**
 * Checks whether upgrading a Parent POM / Imported BOM has already resolved (subsumed) a child CVE.
 * Uses refreshed live Maven inventory first, then local ~/.m2 POM resolution, falling back gracefully to the offline BOM matrix.
 */
export function evaluateChildSubsumption({
  upgradedBoms = [],
  childPackageKey,
  minFixedVersion,
  refreshedInventory = null,
  bomMatrix = null,
  overlayDir = null,
  m2RepoDir = undefined
}) {
  if (!upgradedBoms.length || !childPackageKey || !minFixedVersion) {
    return { subsumed: false, byParent: null, resolvedVersion: null, source: null };
  }

  const pkgLower = String(childPackageKey).toLowerCase();

  // 1. Primary: real Maven dependency:tree / refreshed inventory resolution
  if (refreshedInventory?.resolutionSource === 'maven-dependency-tree') {
    const comp = (refreshedInventory.components || []).find(
      (c) => `${c.group}:${c.name}`.toLowerCase() === pkgLower
    );
    if (comp?.version && comp.version !== 'managed' && compareVersions(comp.version, minFixedVersion) >= 0) {
      return {
        subsumed: true,
        byParent: upgradedBoms[0],
        resolvedVersion: comp.version,
        source: 'maven-dependency-tree'
      };
    }
  }

  // 1.5. Live Local ~/.m2 POM recursive resolution (covers ANY Spring Boot / corporate Parent BOM at 0 tokens!)
  for (const bom of upgradedBoms) {
    const localManaged = resolveManagedVersionsFromLocalPom(bom.packageKey, bom.targetVersion, m2RepoDir ? { m2RepoDir } : {});
    if (!localManaged) continue;
    let managedVer = Object.entries(localManaged).find(([k]) => k.toLowerCase() === pkgLower)?.[1] || null;
    if (!managedVer) {
      const fam = resolveCohesiveBomFamily(childPackageKey);
      if (fam) {
        managedVer = Object.entries(localManaged).find(([k]) => resolveCohesiveBomFamily(k)?.id === fam.id)?.[1] || null;
      }
    }
    if (managedVer && compareVersions(managedVer, minFixedVersion) >= 0) {
      return {
        subsumed: true,
        byParent: bom,
        resolvedVersion: managedVer,
        source: 'local-m2-pom'
      };
    }
  }

  // 2. Secondary: offline-safe BOM managed version matrix (built-in + optional enterprise overlay)
  const matrix = bomMatrix || loadBomManagedMatrix(overlayDir);
  for (const bom of upgradedBoms) {
    const versionsMap = matrix[bom.packageKey];
    if (!versionsMap) continue;
    // Exact version match, or highest matrix version <= upgraded target within the same major.minor line
    let managedMap = versionsMap[bom.targetVersion] || null;
    if (!managedMap) {
      const targetP = parseVersion(bom.targetVersion);
      const sameMinorKeys = Object.keys(versionsMap)
        .filter((k) => {
          const p = parseVersion(k);
          return p.major === targetP.major && p.minor === targetP.minor && compareVersions(k, bom.targetVersion) <= 0;
        })
        .sort(compareVersions);
      if (sameMinorKeys.length > 0) {
        managedMap = versionsMap[sameMinorKeys[sameMinorKeys.length - 1]];
      }
    }
    if (!managedMap) continue;

    // Direct match or cohesive family match
    let managedVer = null;
    for (const [k, v] of Object.entries(managedMap)) {
      if (k.toLowerCase() === pkgLower) {
        managedVer = v;
        break;
      }
    }
    if (!managedVer) {
      const fam = resolveCohesiveBomFamily(childPackageKey);
      if (fam) {
        for (const [k, v] of Object.entries(managedMap)) {
          if (resolveCohesiveBomFamily(k)?.id === fam.id) {
            managedVer = v;
            break;
          }
        }
      }
    }

    if (managedVer && compareVersions(managedVer, minFixedVersion) >= 0) {
      return {
        subsumed: true,
        byParent: bom,
        resolvedVersion: managedVer,
        source: 'bom-version-matrix'
      };
    }
  }

  return { subsumed: false, byParent: null, resolvedVersion: null, source: null };
}

/**
 * Finds stale manual overrides in `pom.xml` (`<properties>` or `<dependencyManagement>`) that
 * are now OLDER THAN OR EQUAL TO the upgraded Parent BOM's managed versions (OpenRewrite
 * `RemoveRedundantDependencyVersions` equivalent). Leaving them behind silently downgrades
 * the upgraded parent and keeps CVEs alive!
 */
export function findStaleOverridesAfterParentUpgrade({
  bomGraph,
  upgradedBom,
  bomMatrix = null,
  overlayDir = null,
  m2RepoDir = undefined
}) {
  if (!bomGraph || !upgradedBom?.packageKey || !upgradedBom?.targetVersion) return [];
  const localManaged = resolveManagedVersionsFromLocalPom(
    upgradedBom.packageKey,
    upgradedBom.targetVersion,
    m2RepoDir ? { m2RepoDir } : {}
  );
  const matrix = bomMatrix || loadBomManagedMatrix(overlayDir);
  const versionsMap = matrix[upgradedBom.packageKey];
  const managedMap = localManaged || versionsMap?.[upgradedBom.targetVersion] || null;
  if (!managedMap) return [];

  const stale = [];

  // Check <properties> overrides like <snakeyaml.version>1.30</snakeyaml.version>
  for (const propOv of bomGraph.propertyOverrides || []) {
    if (!propOv.familyId) continue;
    for (const [managedPkg, managedVer] of Object.entries(managedMap)) {
      const fam = resolveCohesiveBomFamily(managedPkg);
      if (fam && fam.id === propOv.familyId && compareVersions(propOv.version, managedVer) <= 0) {
        stale.push({
          kind: 'PROPERTY',
          propertyName: propOv.propertyName,
          staleVersion: propOv.version,
          parentManagedVersion: managedVer,
          reason: `Stale property <${propOv.propertyName}>${propOv.version}</${propOv.propertyName}> would silently downgrade ${upgradedBom.packageKey}@${upgradedBom.targetVersion} (which manages ${managedVer}).`
        });
        break;
      }
    }
  }

  // Check <dependencyManagement> explicit overrides
  for (const dmOv of bomGraph.managedOverrides || []) {
    const managedVer = Object.entries(managedMap).find(
      ([k]) => k.toLowerCase() === dmOv.packageKey.toLowerCase()
    )?.[1];
    if (managedVer && dmOv.version && dmOv.version !== 'managed' && compareVersions(dmOv.version, managedVer) <= 0) {
      stale.push({
        kind: 'DEPENDENCY_MANAGEMENT',
        packageKey: dmOv.packageKey,
        staleVersion: dmOv.version,
        parentManagedVersion: managedVer,
        reason: `Stale <dependencyManagement> pin ${dmOv.packageKey}@${dmOv.version} is <= parent managed version ${managedVer}.`
      });
    }
  }

  return stale;
}

const CI_FRIENDLY_VERSION_PROPS = new Set(['revision', 'sha1', 'changelist', 'project.version', 'project.parent.version']);

function parseScmRepoUrlFromPom(cleanPom) {
  const scmBlock = cleanPom.match(/<scm>([\s\S]*?)<\/scm>/)?.[1];
  if (!scmBlock) return null;
  const raw =
    scmBlock.match(/<developerConnection>([^<]+)<\/developerConnection>/)?.[1] ||
    scmBlock.match(/<connection>([^<]+)<\/connection>/)?.[1] ||
    scmBlock.match(/<url>([^<]+)<\/url>/)?.[1] ||
    null;
  if (!raw) return null;
  return raw.trim().replace(/^scm:git:/i, '').trim();
}

function parseEnforcerAndPluginsFromPom(cleanPom, props = {}) {
  const plugins = {};
  const enforcerRules = [];
  const buildBlock = cleanPom.match(/<build>([\s\S]*?)<\/build>/)?.[1] || '';
  for (const pm of buildBlock.matchAll(/<plugin>([\s\S]*?)<\/plugin>/g)) {
    const pb = pm[1];
    const g = resolveNestedProps(pb.match(/<groupId>([^<]+)<\/groupId>/)?.[1]?.trim() || 'org.apache.maven.plugins', props);
    const a = resolveNestedProps(pb.match(/<artifactId>([^<]+)<\/artifactId>/)?.[1]?.trim() || '', props);
    const v = resolveNestedProps(pb.match(/<version>([^<]+)<\/version>/)?.[1]?.trim() || '', props);
    if (a && v && !v.includes('${')) plugins[`${g}:${a}`] = v;
    if (a === 'maven-enforcer-plugin') {
      if (/<requireJavaVersion>/.test(pb)) {
        const reqJava = pb.match(/<requireJavaVersion>[\s\S]*?<version>([^<]+)<\/version>/)?.[1]?.trim() || 'configured';
        enforcerRules.push({ rule: 'requireJavaVersion', spec: resolveNestedProps(reqJava, props) });
      }
      if (/<bannedDependencies>/.test(pb)) enforcerRules.push({ rule: 'bannedDependencies', spec: 'configured' });
      if (/<requireUpperBoundDeps\s*\/?>/.test(pb)) enforcerRules.push({ rule: 'requireUpperBoundDeps', spec: 'configured' });
    }
  }
  return { plugins, enforcerRules };
}

function parseDirectDependenciesFromPom(cleanPom, props = {}) {
  const depsOnly = cleanPom
    .replace(/<parent>[\s\S]*?<\/parent>/g, '')
    .replace(/<dependencyManagement>[\s\S]*?<\/dependencyManagement>/g, '')
    .replace(/<build>[\s\S]*?<\/build>/g, '');
  const out = [];
  for (const m of depsOnly.matchAll(/<dependency>([\s\S]*?)<\/dependency>/g)) {
    const b = m[1];
    const g = resolveNestedProps(b.match(/<groupId>([^<]+)<\/groupId>/)?.[1]?.trim() || '', props);
    const a = resolveNestedProps(b.match(/<artifactId>([^<]+)<\/artifactId>/)?.[1]?.trim() || '', props);
    const rawV = b.match(/<version>([^<]+)<\/version>/)?.[1]?.trim() || null;
    if (!g || !a) continue;
    const propMatch = rawV ? rawV.match(/^\$\{([^}]+)\}$/) : null;
    const resolvedV = rawV ? resolveNestedProps(rawV, props) : null;
    out.push({
      group: g,
      name: a,
      packageKey: `${g}:${a}`,
      rawVersion: rawV,
      propName: propMatch ? propMatch[1] : null,
      version: resolvedV
    });
  }
  return out;
}

/**
 * Evaluates an imported BOM (`<type>pom</type><scope>import</scope>`) in its OWN isolated Maven
 * property scope (walking that BOM's own `<parent>` chain and nested `<scope>import</scope>` BOMs
 * with closest-first & first-declaration-wins precedence — never leaking the importer's `<properties>`!).
 */
function resolveImportedBomManagedIsolated(bomKey, bomVer, pomXmlLoader, { maxDepth = 10, visitedOuter = new Set() } = {}) {
  const bomSpine = [];
  const seenSpine = new Set();
  let curKey = bomKey;
  let curVer = bomVer;
  let depth = 0;

  while (curKey && curVer && curKey.includes(':') && depth <= maxDepth) {
    const id = `${curKey}@${curVer}`;
    if (seenSpine.has(id) || visitedOuter.has(id)) break;
    seenSpine.add(id);
    const raw = pomXmlLoader(curKey, curVer);
    if (!raw) break;
    const clean = stripXmlComments(raw);
    const [g] = curKey.split(':');
    const localProps = parsePropertiesBlock(clean);
    localProps['project.version'] = curVer;
    localProps['project.groupId'] = g;
    const pMeta = parseParentTagMeta(clean, localProps);
    bomSpine.push({ packageKey: curKey, version: curVer, clean, localProps, dmBlocks: extractDependencyManagementBlocks(clean) });
    if (pMeta && pMeta.version && !pMeta.version.includes('${')) {
      curKey = pMeta.packageKey;
      curVer = pMeta.version;
      depth += 1;
    } else {
      break;
    }
  }

  // Phase A (BOM-local): merge BOM's own parent-chain properties closest-first (root -> BOM)
  const bomProps = {};
  for (let i = bomSpine.length - 1; i >= 0; i--) {
    Object.assign(bomProps, bomSpine[i].localProps);
  }
  const interpolatedBomProps = {};
  for (const [k, v] of Object.entries(bomProps)) {
    interpolatedBomProps[k] = resolveNestedProps(v, bomProps);
  }

  // Phase B (BOM-local): direct DM entries closest-first, then nested imported BOMs closest-first & top-to-bottom
  const managed = {};
  const nestedImports = [];
  for (const node of bomSpine) {
    const nodeProps = { ...interpolatedBomProps, 'project.version': node.version, 'project.groupId': node.packageKey.split(':')[0] };
    for (const dmBlock of node.dmBlocks) {
      for (const m of dmBlock.matchAll(/<dependency>([\s\S]*?)<\/dependency>/g)) {
        const block = m[1];
        const dg = resolveNestedProps(block.match(/<groupId>([^<]+)<\/groupId>/)?.[1]?.trim() || '', nodeProps);
        const da = resolveNestedProps(block.match(/<artifactId>([^<]+)<\/artifactId>/)?.[1]?.trim() || '', nodeProps);
        const rawDv = block.match(/<version>([^<]+)<\/version>/)?.[1]?.trim() || '';
        const dv = resolveNestedProps(rawDv, nodeProps);
        const scope = (block.match(/<scope>([^<]+)<\/scope>/)?.[1] || '').trim().toLowerCase();
        const type = (block.match(/<type>([^<]+)<\/type>/)?.[1] || '').trim().toLowerCase();
        if (!dg || !da || !dv || dv.includes('${')) continue;
        if (scope === 'import' && type === 'pom') {
          nestedImports.push({ key: `${dg}:${da}`, ver: dv, declaredIn: `${node.packageKey}@${node.version}` });
        } else {
          const depKey = `${dg}:${da}`;
          if (!managed[depKey]) {
            managed[depKey] = { version: dv, declaredIn: `${node.packageKey}@${node.version}`, bomKey: node.packageKey, bomVersion: node.version };
          }
        }
      }
    }
  }

  const nextVisited = new Set([...visitedOuter, ...seenSpine]);
  for (const imp of nestedImports) {
    if (nextVisited.has(`${imp.key}@${imp.ver}`)) continue;
    const subManaged = resolveImportedBomManagedIsolated(imp.key, imp.ver, pomXmlLoader, {
      maxDepth: Math.max(2, maxDepth - 1),
      visitedOuter: nextVisited
    });
    for (const [depKey, info] of Object.entries(subManaged)) {
      if (!managed[depKey]) {
        managed[depKey] = info;
      }
    }
  }
  return managed;
}

/**
 * True Maven 2-Phase Multi-Level Parent POM Model Builder (`DefaultModelBuilder`-aligned):
 *   - Supports arbitrarily deep multi-level `<parent>` chains (`maxDepth = 12`):
 *     `leaf -> sub-module-parent -> repo-root -> squad-parent -> lob-parent -> corp-base -> spring-boot-starter-parent -> spring-boot-dependencies`
 *   - Resolves local `<relativePath>` in-repo parents FIRST (including CI-friendly `${revision}`),
 *     then `pomMap` / `~/.m2` / Nexus XML.
 *   - Phase A: Merges `<properties>` (including `<activeByDefault>true</activeByDefault>` profiles)
 *     closest-first across the entire `<parent>` spine so intermediate parent property overrides
 *     propagate into grandparent `<dependencyManagement>` & ancestor BOM import expressions!
 *   - Phase B: Evaluates `<dependencyManagement>` strictly closest-first:
 *       Rank 1: Ancestor direct `<dependencyManagement>` (Level 1 > Level 2 > ... > Level K)
 *       Rank 2: `<scope>import</scope>` BOMs (Child > Level 1 > ... > Level K; first-declared wins),
 *               tracking `INHERITED_BOM_PROPERTY` (when an ancestor `<parent>` imports a BOM via `${prop}`)
 *               separately from opaque `IMPORTED_BOM` (literal or nested inside another imported BOM).
 */
function mergeParentModelFromPomChain(
  childBomGraph,
  pomXmlLoaderSyncOrResolvedMap,
  { maxDepth = 12, repoDir = null, pomPath = null } = {}
) {
  const effectivePomPath = pomPath || childBomGraph?.pomPath || 'pom.xml';
  const startPomAbs = repoDir ? path.resolve(repoDir, effectivePomPath) : null;

  // Step 1: Assemble the full `<parent>` spine from Level 1 (direct parent) -> Level K (root parent)
  const spine = []; // ordered closest-first: index 0 = Level 1 (direct parent), index K-1 = Root
  const unresolvedAncestors = [];
  const seenSpine = new Set();

  let curParentMeta = childBomGraph?.parent
    ? {
        groupId: childBomGraph.parent.group || childBomGraph.parent.packageKey?.split(':')[0],
        artifactId: childBomGraph.parent.name || childBomGraph.parent.packageKey?.split(':')[1],
        packageKey: childBomGraph.parent.packageKey,
        rawVersion: childBomGraph.parent.rawVersion || childBomGraph.parent.version,
        version: childBomGraph.parent.version,
        relativePath: childBomGraph.parent.relativePath ?? '../pom.xml'
      }
    : null;
  let curPomAbs = startPomAbs;
  let depth = 1;

  while (curParentMeta?.packageKey && depth <= maxDepth) {
    const pkgKey = curParentMeta.packageKey;
    const rawVer = curParentMeta.rawVersion || curParentMeta.version;
    const ver = curParentMeta.version;

    // 1A. Try local `<relativePath>` first (supports multi-level in-repo parent POMs & `${revision}`!)
    const localHit = tryLoadLocalRelativeParentPom(curPomAbs, curParentMeta, repoDir);
    const resolvedXml =
      localHit?.xml ||
      (ver && ver !== 'unknown' && !ver.includes('${') ? pomXmlLoaderSyncOrResolvedMap(pkgKey, ver) : null);

    const dedupKey = `${pkgKey}@${localHit?.absPath || ver || rawVer || 'unknown'}`;
    if (seenSpine.has(dedupKey)) break;
    seenSpine.add(dedupKey);

    const ownership = localHit?.inRepo
      ? 'IN_REPO'
      : classifyParentOwnership(pkgKey.split(':')[0], {
          relativePath: curParentMeta.relativePath,
          repoDir,
          pomDir: curPomAbs ? path.dirname(curPomAbs) : null
        });

    if (!resolvedXml) {
      const stub = {
        depth,
        packageKey: pkgKey,
        version: ver || rawVer || 'unknown',
        rawVersion: rawVer || ver || 'unknown',
        role: depth === 1 ? 'PARENT_POM' : 'GRANDPARENT_POM',
        ownership,
        xmlResolved: false,
        scmRepoUrl: null,
        clean: null,
        localProps: {},
        dmBlocks: []
      };
      spine.push(stub);
      unresolvedAncestors.push({ depth, packageKey: pkgKey, version: stub.version, ownership });
      break;
    }

    const clean = stripXmlComments(resolvedXml);
    const localProps = parsePropertiesBlock(clean);
    const [g] = pkgKey.split(':');
    const strippedTop = clean
      .replace(/<parent>[\s\S]*?<\/parent>/g, '')
      .replace(/<dependencyManagement>[\s\S]*?<\/dependencyManagement>/g, '')
      .replace(/<dependencies>[\s\S]*?<\/dependencies>/g, '')
      .replace(/<build>[\s\S]*?<\/build>/g, '')
      .replace(/<profiles>[\s\S]*?<\/profiles>/g, '');
    const ownRawVer = strippedTop.match(/<version>([^<]+)<\/version>/)?.[1]?.trim() || null;
    const resolvedLocalVer =
      ver && ver !== 'unknown' && !ver.includes('${')
        ? ver
        : resolveNestedProps(ownRawVer || rawVer || 'unknown', localProps);

    if (resolvedLocalVer && !resolvedLocalVer.includes('${')) {
      localProps['project.version'] = resolvedLocalVer;
    }
    localProps['project.groupId'] = g;

    const nodeScm = parseScmRepoUrlFromPom(clean);
    const nextParentMeta = parseParentTagMeta(clean, localProps);

    spine.push({
      depth,
      packageKey: pkgKey,
      version: resolvedLocalVer,
      rawVersion: rawVer || ownRawVer || resolvedLocalVer,
      role: depth === 1 ? 'PARENT_POM' : 'GRANDPARENT_POM',
      ownership,
      xmlResolved: true,
      localFilePath: localHit?.absPath || null,
      scmRepoUrl: nodeScm,
      clean,
      localProps,
      dmBlocks: extractDependencyManagementBlocks(clean)
    });

    curParentMeta = nextParentMeta;
    curPomAbs = localHit?.absPath || null;
    depth += 1;
  }

  // Step 2 (Phase A): Merge `<properties>` closest-first (Root Level K -> ... -> Level 1)
  const parentChainPropsRaw = {};
  for (let i = spine.length - 1; i >= 0; i--) {
    if (spine[i].xmlResolved) {
      Object.assign(parentChainPropsRaw, spine[i].localProps);
    }
  }
  // Interpolate cross-level property references (e.g. parent defines propA=${propB} defined in grandparent)
  const parentChainProperties = {};
  for (const [k, v] of Object.entries(parentChainPropsRaw)) {
    parentChainProperties[k] = resolveNestedProps(v, parentChainPropsRaw);
  }
  // Resolve any CI-friendly `${revision}` versions along the spine now that root `<properties>` are merged!
  for (const node of spine) {
    if (node.version && node.version.includes('${')) {
      node.version = resolveNestedProps(node.version, parentChainProperties);
    }
  }
  if (childBomGraph?.parent?.version && childBomGraph.parent.version.includes('${')) {
    childBomGraph.parent.version = resolveNestedProps(childBomGraph.parent.version, {
      ...parentChainProperties,
      ...(childBomGraph.properties || {})
    });
  }

  // Collect pluginVersions, enforcerRules (root -> direct parent) and closest corporate/parent scmRepoUrl
  const pluginVersions = {};
  const enforcerRules = [];
  for (let i = spine.length - 1; i >= 0; i--) {
    if (!spine[i].xmlResolved) continue;
    const { plugins, enforcerRules: rules } = parseEnforcerAndPluginsFromPom(spine[i].clean, parentChainProperties);
    Object.assign(pluginVersions, plugins);
    for (const r of rules) {
      if (!enforcerRules.some((x) => x.rule === r.rule && x.spec === r.spec)) enforcerRules.push(r);
    }
  }
  const scmRepoUrl = spine.find((n) => n.scmRepoUrl)?.scmRepoUrl || null;

  // Step 3 (Phase B): Exact Maven Closest-First `<dependencyManagement>` Precedence
  const effectiveManagedVersions = {};
  const managedOriginMap = {};
  const shadowedDeclarations = {};
  const pendingBomImports = []; // ordered closest-first: Child (depth 0) -> Level 1 -> Level 2 -> ... -> Level K
  const importedBomLineage = [];

  // Record child's own `<scope>import</scope>` BOMs at depth 0 (evaluated AFTER parent direct DM in Maven?
  // Note: child direct DM beats everything, while child `<scope>import</scope>` BOMs beat parent `<scope>import</scope>` BOMs
  // AND parent direct DM vs child imported BOM: in Maven, child's `<dependencyManagement>` entries (including expanded child BOMs)
  // are declared in child POM so they sit above parent's `<dependencyManagement>`!)
  const mergedWithChildPropsRaw = { ...parentChainProperties, ...(childBomGraph?.properties || {}) };
  const mergedWithChildProps = {};
  for (const [k, v] of Object.entries(mergedWithChildPropsRaw)) {
    mergedWithChildProps[k] = resolveNestedProps(v, mergedWithChildPropsRaw);
  }

  // 3A. Direct `<dependencyManagement>` entries across the `<parent>` spine — CLOSEST-FIRST (Level 1 beats Level 2 beats Level 3!)
  for (const node of spine) {
    if (!node.xmlResolved) continue;
    const evalProps = {
      ...parentChainProperties,
      'project.version': node.version,
      'project.groupId': node.packageKey.split(':')[0]
    };
    let localImportOrder = 0;
    for (const dmBlock of node.dmBlocks) {
      for (const m of dmBlock.matchAll(/<dependency>([\s\S]*?)<\/dependency>/g)) {
        const block = m[1];
        const dg = resolveNestedProps(block.match(/<groupId>([^<]+)<\/groupId>/)?.[1]?.trim() || '', evalProps);
        const da = resolveNestedProps(block.match(/<artifactId>([^<]+)<\/artifactId>/)?.[1]?.trim() || '', evalProps);
        const rawDv = block.match(/<version>([^<]+)<\/version>/)?.[1]?.trim() || '';
        const dv = resolveNestedProps(rawDv, evalProps);
        const scope = (block.match(/<scope>([^<]+)<\/scope>/)?.[1] || '').trim().toLowerCase();
        const type = (block.match(/<type>([^<]+)<\/type>/)?.[1] || '').trim().toLowerCase();
        if (!dg || !da || !dv || dv.includes('${')) continue;

        const propExprMatch = rawDv.match(/^\$\{([^}]+)\}$/);
        if (scope === 'import' && type === 'pom') {
          localImportOrder += 1;
          pendingBomImports.push({
            bomKey: `${dg}:${da}`,
            bomVersion: dv,
            rawVersion: rawDv,
            propName: propExprMatch ? propExprMatch[1] : null,
            ancestorDepth: node.depth,
            declaredIn: `${node.packageKey}@${node.version}`,
            importOrder: localImportOrder,
            viaParentChain: true
          });
          importedBomLineage.push({
            packageKey: `${dg}:${da}`,
            version: dv,
            declaredIn: `${node.packageKey}@${node.version}`,
            ancestorDepth: node.depth,
            propName: propExprMatch ? propExprMatch[1] : null
          });
        } else {
          const depKey = `${dg}:${da}`;
          const candidateOrigin = {
            version: dv,
            originKind: propExprMatch ? 'INHERITED_PROPERTY' : 'PARENT_LITERAL_DM',
            propName: propExprMatch ? propExprMatch[1] : null,
            bomKey: null,
            bomVersion: null,
            ancestorDepth: node.depth,
            declaredIn: `${node.packageKey}@${node.version}`
          };
          if (!effectiveManagedVersions[depKey]) {
            effectiveManagedVersions[depKey] = dv;
            managedOriginMap[depKey] = candidateOrigin;
          } else {
            // Track shadowed lower-precedence ancestor declaration for audit/diagnostics!
            if (!shadowedDeclarations[depKey]) shadowedDeclarations[depKey] = [];
            shadowedDeclarations[depKey].push(candidateOrigin);
          }
        }
      }
    }
  }

  // 3B. Child's own `<scope>import</scope>` BOMs (depth 0) + Ancestor `<scope>import</scope>` BOMs (Level 1 -> Level K)
  // First-declaration-wins at closest level; direct parent DM ALWAYS takes precedence over ancestor imported BOMs!
  let childImpOrder = 0;
  for (const imp of childBomGraph?.importedBoms || []) {
    const resolvedImpVer = resolveNestedProps(imp.rawVersion || imp.version || '', mergedWithChildProps);
    if (imp.packageKey && resolvedImpVer && resolvedImpVer !== 'managed' && !resolvedImpVer.includes('${')) {
      childImpOrder += 1;
      pendingBomImports.unshift({
        bomKey: imp.packageKey,
        bomVersion: resolvedImpVer,
        rawVersion: imp.rawVersion || resolvedImpVer,
        propName: imp.propName || null,
        ancestorDepth: 0,
        declaredIn: 'child:pom.xml',
        importOrder: childImpOrder,
        viaParentChain: false
      });
    }
  }

  // Sort pendingBomImports strictly by ancestorDepth ascending (0 -> 1 -> 2 -> ...), then importOrder ascending!
  pendingBomImports.sort((a, b) => a.ancestorDepth - b.ancestorDepth || a.importOrder - b.importOrder);

  for (const bomReq of pendingBomImports) {
    const bomManaged = resolveImportedBomManagedIsolated(bomReq.bomKey, bomReq.bomVersion, pomXmlLoaderSyncOrResolvedMap, {
      maxDepth: Math.max(4, maxDepth - bomReq.ancestorDepth)
    });
    for (const [depKey, info] of Object.entries(bomManaged)) {
      // Distinguish `INHERITED_BOM_PROPERTY` (an ancestor `<parent>` directly imported THIS BOM via `${prop}`,
      // e.g. `spring-boot-dependencies` importing `jackson-bom:${jackson-bom.version}`) from opaque `IMPORTED_BOM`
      // (either imported with a literal version OR nested inside an imported BOM like corporate parent importing spring-boot-dependencies!).
      const isDirectAncestorBomProp =
        bomReq.viaParentChain &&
        Boolean(bomReq.propName) &&
        info.bomKey.toLowerCase() === bomReq.bomKey.toLowerCase();

      const originRecord = {
        version: info.version,
        originKind: isDirectAncestorBomProp ? 'INHERITED_BOM_PROPERTY' : 'IMPORTED_BOM',
        propName: isDirectAncestorBomProp ? bomReq.propName : null,
        bomKey: info.bomKey,
        bomVersion: info.bomVersion,
        importedVia: bomReq.bomKey,
        importOrder: bomReq.importOrder,
        ancestorDepth: bomReq.ancestorDepth,
        declaredIn: bomReq.declaredIn
      };

      if (!effectiveManagedVersions[depKey]) {
        effectiveManagedVersions[depKey] = info.version;
        managedOriginMap[depKey] = originRecord;
      } else if (bomReq.ancestorDepth === 0 && managedOriginMap[depKey]?.ancestorDepth > 0) {
        // Child's own `<scope>import</scope>` BOM overrides ancestor parent DM!
        if (!shadowedDeclarations[depKey]) shadowedDeclarations[depKey] = [];
        shadowedDeclarations[depKey].push(managedOriginMap[depKey]);
        effectiveManagedVersions[depKey] = info.version;
        managedOriginMap[depKey] = originRecord;
      } else {
        if (!shadowedDeclarations[depKey]) shadowedDeclarations[depKey] = [];
        shadowedDeclarations[depKey].push(originRecord);
      }
    }
  }

  for (const [depKey, shadows] of Object.entries(shadowedDeclarations)) {
    if (managedOriginMap[depKey]) {
      managedOriginMap[depKey].shadowedAncestors = shadows;
    }
  }

  // Keep ancestorChain ordered root -> direct parent for backward compatibility with existing consumers,
  // while preserving explicit `depth` (1 = direct parent, 2 = grandparent, ..., K = root)!
  const ancestorChain = [...spine].reverse().map((n) => ({
    packageKey: n.packageKey,
    version: n.version,
    depth: n.depth,
    role: n.role,
    ownership: n.ownership,
    xmlResolved: n.xmlResolved,
    scmRepoUrl: n.scmRepoUrl || null
  }));
  const grandparents = ancestorChain.filter((n) => n.depth > 1);

  const effectiveJavaVersion = parseJavaMajorVersion(mergedWithChildProps);
  if (childBomGraph && grandparents.length > 0) {
    childBomGraph.grandparents = grandparents;
  }

  const enrichedGraph = {
    ...(childBomGraph || {}),
    grandparents,
    importedBoms: [
      ...(childBomGraph?.importedBoms || []),
      ...importedBomLineage,
      ...Object.values(managedOriginMap)
        .filter((o) => (o.originKind === 'IMPORTED_BOM' || o.originKind === 'INHERITED_BOM_PROPERTY') && o.bomKey)
        .map((o) => ({ packageKey: o.bomKey, version: o.bomVersion }))
    ]
  };
  const effectiveSpringBootLine = detectSpringBootLine(enrichedGraph, []);

  // Compute multi-level corporate lineage summary
  const corporateAncestors = spine.filter((n) => n.ownership === 'CORPORATE');
  const rootCorporateParent = corporateAncestors.length > 0 ? corporateAncestors[corporateAncestors.length - 1] : null;
  const closestCorporateParent = corporateAncestors.length > 0 ? corporateAncestors[0] : null;

  return {
    parent: childBomGraph?.parent || null,
    parentChainDepth: spine.length,
    ancestorChain,
    grandparents,
    unresolvedAncestors,
    hasUnresolvedAncestors: unresolvedAncestors.length > 0,
    closestCorporateParent: closestCorporateParent
      ? {
          packageKey: closestCorporateParent.packageKey,
          version: closestCorporateParent.version,
          depth: closestCorporateParent.depth,
          scmRepoUrl: closestCorporateParent.scmRepoUrl || null
        }
      : null,
    rootCorporateParent: rootCorporateParent
      ? {
          packageKey: rootCorporateParent.packageKey,
          version: rootCorporateParent.version,
          depth: rootCorporateParent.depth,
          scmRepoUrl: rootCorporateParent.scmRepoUrl || null
        }
      : null,
    importedBomLineage,
    effectiveProperties: mergedWithChildProps,
    parentChainProperties,
    effectiveJavaVersion,
    effectiveSpringBootLine,
    effectiveManagedVersions,
    managedOriginMap,
    scmRepoUrl,
    enforcerRules,
    pluginVersions
  };
}

/**
 * Traces a managed dependency across an N-level Maven parent hierarchy to identify:
 *  - `declaringAncestor`: the exact parent/grandparent level that manages/pins `packageKey`
 *  - `owningCorporateParent`: the closest CORPORATE ancestor owning or wrapping the declaring level
 *    (so Platform/LOB escalation targets the exact owning corporate parent POM, not the wrong layer!)
 *  - `rootCorporateParent`: the highest corporate ancestor in the chain
 */
export function resolveOwningAncestorForDependency(effectiveParentModel, packageKey) {
  if (!effectiveParentModel || !packageKey) return null;
  const pkgLower = String(packageKey).toLowerCase();
  let origin =
    effectiveParentModel.managedOriginMap?.[packageKey] ||
    Object.entries(effectiveParentModel.managedOriginMap || {}).find(([k]) => k.toLowerCase() === pkgLower)?.[1] ||
    null;
  if (!origin) {
    const fam = resolveCohesiveBomFamily(packageKey);
    if (fam) {
      origin =
        Object.entries(effectiveParentModel.managedOriginMap || {}).find(
          ([k]) => resolveCohesiveBomFamily(k)?.id === fam.id
        )?.[1] || null;
    }
  }
  const closestFirst = [...(effectiveParentModel.ancestorChain || [])].sort((a, b) => (a.depth ?? 99) - (b.depth ?? 99));
  const declaringAncestor =
    origin?.ancestorDepth != null
      ? closestFirst.find((a) => a.depth === origin.ancestorDepth) || null
      : null;

  // Find the closest CORPORATE ancestor at or below the declaring ancestor's depth (e.g. if Level 4 OSS
  // spring-boot-dependencies declares Jackson, the corporate parent wrapping it at Level 2/3 owns the upgrade!)
  const corporateCandidates = closestFirst.filter((a) => a.ownership === 'CORPORATE');
  const owningCorporateParent =
    (declaringAncestor?.ownership === 'CORPORATE'
      ? declaringAncestor
      : corporateCandidates.filter((c) => declaringAncestor == null || c.depth <= declaringAncestor.depth).slice(-1)[0]) ||
    corporateCandidates[0] ||
    null;

  return {
    packageKey,
    origin,
    declaringAncestor,
    owningCorporateParent,
    rootCorporateParent: effectiveParentModel.rootCorporateParent || null,
    chainDepth: effectiveParentModel.parentChainDepth ?? closestFirst.length,
    chainSummary: closestFirst.map((a) => `${a.packageKey}@${a.version} [${a.ownership}]`).join(' -> ')
  };
}

/**
 * Recursively discovers ALL nested `<modules>` POM files inside a multi-level Maven reactor
 * (`pom.xml -> services/pom.xml -> services/payment-api/pom.xml`), tracking parent-chain lineage
 * so independent sub-projects with a different `<parent>` are distinguished cleanly.
 */
export function collectReactorPomFiles(repoDir, { maxDepth = 8 } = {}) {
  const results = [];
  if (!repoDir) return results;
  const rootPomAbs = path.join(repoDir, 'pom.xml');
  if (!fs.existsSync(rootPomAbs)) return results;

  const visited = new Set();
  const rootPomText = fs.readFileSync(rootPomAbs, 'utf8');
  const rootGraph = parsePomHierarchy(rootPomText, { repoDir, pomPath: 'pom.xml' });
  const rootChainKeys = new Set();
  if (rootGraph.project?.group && rootGraph.project?.name) {
    rootChainKeys.add(`${rootGraph.project.group}:${rootGraph.project.name}`.toLowerCase());
  }
  if (rootGraph.parent?.packageKey) {
    rootChainKeys.add(rootGraph.parent.packageKey.toLowerCase());
  }

  const walk = (relPomPath, depth, parentModuleKey = null) => {
    if (depth > maxDepth) return;
    const normRel = relPomPath.replace(/\\/g, '/');
    const abs = path.resolve(repoDir, normRel);
    if (visited.has(abs) || !fs.existsSync(abs)) return;
    visited.add(abs);

    let raw;
    try {
      raw = fs.readFileSync(abs, 'utf8');
    } catch {
      return;
    }
    const bomGraph = parsePomHierarchy(raw, { repoDir, pomPath: normRel });
    const ownKey =
      bomGraph.project?.group && bomGraph.project?.name
        ? `${bomGraph.project.group}:${bomGraph.project.name}`.toLowerCase()
        : null;
    const parentKeyLower = bomGraph.parent?.packageKey?.toLowerCase() || null;
    const inheritsFromRootChain =
      depth === 0 ||
      !parentKeyLower ||
      rootChainKeys.has(parentKeyLower) ||
      (parentModuleKey && parentKeyLower === parentModuleKey);

    if (inheritsFromRootChain && ownKey) {
      rootChainKeys.add(ownKey);
    }

    const dirRel = path.posix.dirname(normRel) === '.' ? '' : path.posix.dirname(normRel);
    results.push({
      relPomPath: normRel,
      absPomPath: abs,
      dirRel,
      depth,
      inheritsFromRootChain,
      pomText: raw,
      bomGraph
    });

    for (const mod of bomGraph.modules || []) {
      if (!mod || mod.includes('..')) continue;
      const childRel = path.posix.join(dirRel, mod.replace(/\\/g, '/'), 'pom.xml');
      walk(childRel, depth + 1, ownKey || parentModuleKey);
    }
  };

  walk('pom.xml', 0, null);
  return results;
}

/**
 * Synchronous N-level Effective-BOM resolver using local `<relativePath>`, `~/.m2/repository`,
 * and optional offline `pomMap` (`maxDepth = 12`, true Maven 2-phase closest-first inheritance).
 */
export function resolveEffectivePomChain(
  pomTextOrGraph,
  {
    repoDir = null,
    pomPath = 'pom.xml',
    m2RepoDir = process.env.MAVEN_REPO_LOCAL || path.join(os.homedir(), '.m2', 'repository'),
    pomMap = null,
    maxDepth = 12
  } = {}
) {
  const bomGraph =
    typeof pomTextOrGraph === 'string'
      ? parsePomHierarchy(pomTextOrGraph, { repoDir, pomPath })
      : pomTextOrGraph;

  const loaderSync = (pkgKey, ver) => {
    const gav = `${pkgKey}@${ver}`;
    if (pomMap) {
      const hit = pomMap[gav] || pomMap[gav.toLowerCase()];
      if (hit) return String(hit);
    }
    const [g, a] = pkgKey.split(':');
    const localPath = path.join(m2RepoDir, ...g.split('.'), a, ver, `${a}-${ver}.pom`);
    if (fs.existsSync(localPath)) {
      try {
        return fs.readFileSync(localPath, 'utf8');
      } catch {
        return null;
      }
    }
    return null;
  };

  return mergeParentModelFromPomChain(bomGraph, loaderSync, { maxDepth, repoDir, pomPath });
}

/**
 * Async 2-Pass N-level Effective-BOM resolver (`maxDepth = 12`):
 *   - Pass 1: Walks the entire `<parent>` spine (checking local `<relativePath>` first, then `~/.m2`,
 *     `pomMap`, and 1-shot internal Nexus HTTP `.pom` fetches) and merges `<properties>` closest-first
 *     so intermediate parent property overrides propagate to grandparent `<dependencyManagement>`!
 *   - Pass 2: Interpolates EVERY ancestor & child `<scope>import</scope>` BOM version using the merged
 *     multi-level properties, then recursively fetches each imported BOM + its own `<parent>` / nested BOMs
 *     in its own isolated property scope!
 */
export async function resolveEffectivePomChainAsync(
  pomTextOrGraph,
  {
    repoDir = null,
    pomPath = 'pom.xml',
    m2RepoDir = process.env.MAVEN_REPO_LOCAL || path.join(os.homedir(), '.m2', 'repository'),
    pomMap = null,
    nexusUrl = null,
    nexusUrls = null,
    diskCacheDir = null,
    fetchImpl = globalThis.fetch,
    pomFetchFn = null,
    maxDepth = 12,
    signal = null
  } = {}
) {
  const bomGraph =
    typeof pomTextOrGraph === 'string'
      ? parsePomHierarchy(pomTextOrGraph, { repoDir, pomPath })
      : pomTextOrGraph;

  const resolvedXmlMap = new Map();
  const fetchOnePom = async (pkgKey, ver) => {
    const key = `${pkgKey}@${ver}`;
    if (resolvedXmlMap.has(key)) return resolvedXmlMap.get(key);
    const res =
      typeof pomFetchFn === 'function'
        ? await pomFetchFn(pkgKey, ver)
        : await fetchMavenPomFromRegistries(pkgKey, ver, {
            nexusUrl,
            nexusUrls,
            m2RepoDir,
            pomMap,
            diskCacheDir,
            fetchImpl,
            signal
          });
    const xml = typeof res === 'string' ? res : res?.found ? res.pomXml : null;
    if (xml) resolvedXmlMap.set(key, xml);
    return xml;
  };

  // Pass 1: Walk the entire `<parent>` spine sequentially (depth 1 -> K) so local `<relativePath>`
  // and merged closest-first properties are 100% known BEFORE fetching imported BOMs!
  const spineEntries = [];
  const seenSpine = new Set();
  let curPomAbs = repoDir ? path.resolve(repoDir, pomPath || bomGraph?.pomPath || 'pom.xml') : null;
  let curParentMeta = bomGraph?.parent
    ? {
        groupId: bomGraph.parent.group || bomGraph.parent.packageKey?.split(':')[0],
        artifactId: bomGraph.parent.name || bomGraph.parent.packageKey?.split(':')[1],
        packageKey: bomGraph.parent.packageKey,
        rawVersion: bomGraph.parent.rawVersion || bomGraph.parent.version,
        version: bomGraph.parent.version,
        relativePath: bomGraph.parent.relativePath ?? '../pom.xml'
      }
    : null;

  let spineDepth = 1;
  while (curParentMeta?.packageKey && spineDepth <= maxDepth) {
    const localHit = tryLoadLocalRelativeParentPom(curPomAbs, curParentMeta, repoDir);
    let xml = localHit?.xml || null;
    const ver = curParentMeta.version;
    if (!xml && ver && ver !== 'unknown' && !ver.includes('${')) {
      xml = await fetchOnePom(curParentMeta.packageKey, ver);
    }
    const dedup = `${curParentMeta.packageKey}@${localHit?.absPath || ver || 'unknown'}`;
    if (seenSpine.has(dedup)) break;
    seenSpine.add(dedup);
    if (!xml) break;

    const clean = stripXmlComments(xml);
    const localProps = parsePropertiesBlock(clean);
    if (ver && ver !== 'unknown' && !ver.includes('${')) {
      localProps['project.version'] = ver;
      resolvedXmlMap.set(`${curParentMeta.packageKey}@${ver}`, xml);
    }
    localProps['project.groupId'] = curParentMeta.groupId;
    spineEntries.push({
      packageKey: curParentMeta.packageKey,
      version: ver,
      clean,
      localProps,
      dmBlocks: extractDependencyManagementBlocks(clean)
    });

    curParentMeta = parseParentTagMeta(clean, localProps);
    curPomAbs = localHit?.absPath || null;
    spineDepth += 1;
  }

  // Merge spine properties closest-first (Root -> Direct Parent) so Pass 2 interpolates the REAL BOM versions!
  const spinePropsRaw = {};
  for (let i = spineEntries.length - 1; i >= 0; i--) {
    Object.assign(spinePropsRaw, spineEntries[i].localProps);
  }
  const mergedParentProps = {};
  for (const [k, v] of Object.entries(spinePropsRaw)) {
    mergedParentProps[k] = resolveNestedProps(v, spinePropsRaw);
  }
  const mergedWithChildPropsRaw = { ...mergedParentProps, ...(bomGraph?.properties || {}) };
  const mergedWithChildProps = {};
  for (const [k, v] of Object.entries(mergedWithChildPropsRaw)) {
    mergedWithChildProps[k] = resolveNestedProps(v, mergedWithChildPropsRaw);
  }

  // Pass 2: Parallel BFS fetch of all `<scope>import</scope>` BOMs (and each BOM's own `<parent>` / nested BOMs
  // using that BOM's OWN isolated property context!)
  const bomQueue = [];
  const seenBom = new Set();
  const enqueueBom = (pkgKey, ver, depth) => {
    if (!pkgKey || !ver || depth > maxDepth || !pkgKey.includes(':') || ver === 'unknown' || ver === 'managed' || ver.includes('${')) {
      return;
    }
    const id = `${pkgKey}@${ver}`;
    if (seenBom.has(id)) return;
    seenBom.add(id);
    bomQueue.push({ pkgKey, ver, depth });
  };

  for (const imp of bomGraph?.importedBoms || []) {
    const resolvedVer = resolveNestedProps(imp.rawVersion || imp.version || '', mergedWithChildProps);
    enqueueBom(imp.packageKey, resolvedVer, 1);
  }
  for (const node of spineEntries) {
    const nodeProps = {
      ...mergedParentProps,
      'project.version': resolveNestedProps(node.version || '', mergedParentProps),
      'project.groupId': node.packageKey.split(':')[0]
    };
    for (const dmBlock of node.dmBlocks) {
      for (const m of dmBlock.matchAll(/<dependency>([\s\S]*?)<\/dependency>/g)) {
        const b = m[1];
        const scope = (b.match(/<scope>([^<]+)<\/scope>/)?.[1] || '').trim().toLowerCase();
        const type = (b.match(/<type>([^<]+)<\/type>/)?.[1] || '').trim().toLowerCase();
        if (scope === 'import' && type === 'pom') {
          const dg = resolveNestedProps(b.match(/<groupId>([^<]+)<\/groupId>/)?.[1]?.trim() || '', nodeProps);
          const da = resolveNestedProps(b.match(/<artifactId>([^<]+)<\/artifactId>/)?.[1]?.trim() || '', nodeProps);
          const dv = resolveNestedProps(b.match(/<version>([^<]+)<\/version>/)?.[1]?.trim() || '', nodeProps);
          enqueueBom(`${dg}:${da}`, dv, 1);
        }
      }
    }
  }

  while (bomQueue.length > 0) {
    const batch = bomQueue.splice(0, bomQueue.length);
    await Promise.all(
      batch.map(async ({ pkgKey, ver, depth }) => {
        const xml = await fetchOnePom(pkgKey, ver);
        if (!xml) return;
        const clean = stripXmlComments(xml);
        const ownProps = parsePropertiesBlock(clean);
        const bomProps = { ...ownProps, 'project.version': ver, 'project.groupId': pkgKey.split(':')[0] };

        // Walk this BOM's own `<parent>` chain first so BOM-parent properties propagate into nested `<scope>import</scope>` BOMs!
        const pMeta = parseParentTagMeta(clean, bomProps);
        if (pMeta && pMeta.version && !pMeta.version.includes('${')) {
          const parentXml = await fetchOnePom(pMeta.packageKey, pMeta.version);
          if (parentXml) {
            const parentClean = stripXmlComments(parentXml);
            const parentProps = parsePropertiesBlock(parentClean);
            for (const [pk, pv] of Object.entries(parentProps)) {
              if (!(pk in bomProps)) bomProps[pk] = pv;
            }
          }
          enqueueBom(pMeta.packageKey, pMeta.version, depth + 1);
        }
        for (const dmBlock of extractDependencyManagementBlocks(clean)) {
          for (const m of dmBlock.matchAll(/<dependency>([\s\S]*?)<\/dependency>/g)) {
            const b = m[1];
            const scope = (b.match(/<scope>([^<]+)<\/scope>/)?.[1] || '').trim().toLowerCase();
            const type = (b.match(/<type>([^<]+)<\/type>/)?.[1] || '').trim().toLowerCase();
            if (scope === 'import' && type === 'pom') {
              const dg = resolveNestedProps(b.match(/<groupId>([^<]+)<\/groupId>/)?.[1]?.trim() || '', bomProps);
              const da = resolveNestedProps(b.match(/<artifactId>([^<]+)<\/artifactId>/)?.[1]?.trim() || '', bomProps);
              const dv = resolveNestedProps(b.match(/<version>([^<]+)<\/version>/)?.[1]?.trim() || '', bomProps);
              enqueueBom(`${dg}:${da}`, dv, depth + 1);
            }
          }
        }
      })
    );
  }

  return mergeParentModelFromPomChain(bomGraph, (k, v) => resolvedXmlMap.get(`${k}@${v}`) || null, {
    maxDepth,
    repoDir,
    pomPath
  });
}

/**
 * 0-Token Parent POM Diff comparing two resolved `EffectiveParentModel` snapshots (`oldModel -> newModel`).
 * Classifies upgrade risk (`PARENT_PATCH_SAFE` | `PARENT_MINOR_CANARY` | `PARENT_MAJOR_MIGRATION`).
 */
export function diffEffectiveParentModels(oldModel, newModel) {
  const oldManaged = oldModel?.effectiveManagedVersions || {};
  const newManaged = newModel?.effectiveManagedVersions || {};
  const changedManagedVersions = [];
  let hasMajorLibJump = false;

  for (const [pkgKey, newVer] of Object.entries(newManaged)) {
    const oldVer = oldManaged[pkgKey] || null;
    if (oldVer && oldVer !== newVer) {
      const pOld = parseVersion(oldVer);
      const pNew = parseVersion(newVer);
      const isMajor = pNew.major > pOld.major;
      if (isMajor) hasMajorLibJump = true;
      changedManagedVersions.push({ packageKey: pkgKey, from: oldVer, to: newVer, isMajor });
    }
  }

  const oldJava = oldModel?.effectiveJavaVersion ?? null;
  const newJava = newModel?.effectiveJavaVersion ?? null;
  const javaMajorBump = oldJava != null && newJava != null && newJava > oldJava;

  const oldBoot = oldModel?.effectiveSpringBootLine?.major ?? null;
  const newBoot = newModel?.effectiveSpringBootLine?.major ?? null;
  const jakartaTransition = Boolean((oldBoot === 2 && newBoot != null && newBoot >= 3) || (oldJava != null && oldJava < 17 && newJava != null && newJava >= 17));

  const oldRules = new Set((oldModel?.enforcerRules || []).map((r) => `${r.rule}:${r.spec}`));
  const enforcerRuleChanges = (newModel?.enforcerRules || []).filter((r) => !oldRules.has(`${r.rule}:${r.spec}`));

  const oldP = parseVersion(oldModel?.parent?.version || '0.0.0');
  const newP = parseVersion(newModel?.parent?.version || '0.0.0');

  let impactLevel = 'PARENT_PATCH_SAFE';
  if (newP.major > oldP.major || javaMajorBump || jakartaTransition || hasMajorLibJump) {
    impactLevel = 'PARENT_MAJOR_MIGRATION';
  } else if (newP.minor > oldP.minor || enforcerRuleChanges.length > 0 || changedManagedVersions.length > 5) {
    impactLevel = 'PARENT_MINOR_CANARY';
  }

  return {
    impactLevel,
    changedManagedVersions,
    javaMajorBump,
    oldJavaVersion: oldJava,
    newJavaVersion: newJava,
    jakartaTransition,
    enforcerRuleChanges
  };
}

/**
 * Queries internal Nexus ONCE per unique `(parentKey, installedVersion)` to check whether a newer
 * non-quarantined, EOL-safe corporate/OSS parent version ALREADY exists in Nexus and subsumes child CVEs!
 * Eliminates thousands of unnecessary child overrides across large Java fleets (0 LLM tokens).
 */
export async function discoverUpgradedParentCandidate({
  parentArtifact,
  childFindings = [],
  currentEffectiveModel = null,
  nexusUrl = null,
  nexusUrls = null,
  nexusVersionMap = null,
  pomMap = null,
  m2RepoDir = undefined,
  diskCacheDir = null,
  minEolMonths = 3,
  eolCatalog = null,
  enforceCooldown = true,
  minReleaseAgeHours = 72,
  isKev = false,
  referenceDate = null,
  fetchImpl = globalThis.fetch,
  nexusQueryFn = null,
  pomFetchFn = null,
  nexusCache = null,
  parentDiscoveryCache = null,
  signal = null
} = {}) {
  if (!parentArtifact?.packageKey || !parentArtifact?.version || parentArtifact.version === 'unknown') {
    return { found: false, availability: 'UNKNOWN', candidate: null, rejectedVersions: [], reason: 'Missing parent coordinates' };
  }

  const pkgKey = parentArtifact.packageKey;
  const installedVer = parentArtifact.version;
  const installedP = parseVersion(installedVer);

  // Fleet-level caching of candidate effective-POM models per (parentKey, installedVersion) so 400 Java repos
  // sharing 5 corporate Parent POMs fetch & resolve candidate POMs ONCE instead of 400 times!
  const regSig = [nexusUrl, ...(Array.isArray(nexusUrls) ? nexusUrls : nexusUrls ? [nexusUrls] : [])].filter(Boolean).sort().join('|');
  const fleetLookupKey = `parent-candidates::${pkgKey.toLowerCase()}::${installedVer}::${minEolMonths}::${enforceCooldown ? 1 : 0}::${isKev ? 1 : 0}::${regSig}`;

  const resolveFleetCandidates = async () => {
    const reg =
      typeof nexusQueryFn === 'function'
        ? await nexusQueryFn(pkgKey)
        : await queryNexusAvailableVersions({
            ecosystem: 'java-maven',
            packageKey: pkgKey,
            nexusUrl,
            nexusUrls,
            nexusVersionMap,
            cacheDir: diskCacheDir,
            fetchImpl,
            cache: nexusCache,
            signal
          });

    const quarSet = new Set((reg?.quarantinedVersions || []).map(String));
    const versionTs = reg?.versionTimestamps || {};
    const nowMs =
      referenceDate instanceof Date
        ? referenceDate.getTime()
        : referenceDate
          ? new Date(String(referenceDate).includes('T') ? String(referenceDate) : `${referenceDate}T23:59:59Z`).getTime()
          : Date.now();
    const rejectedVersions = [];
    const newerSafe = (reg?.availableVersions || [])
      .map(String)
      .filter((v) => compareVersions(v, installedVer) > 0)
      .filter((v) => {
        if (quarSet.has(v)) {
          rejectedVersions.push({ version: v, reason: 'quarantined-in-nexus' });
          return false;
        }
        const eol = evaluateEolHorizon(pkgKey, v, { minEolMonths, referenceDate, eolCatalog });
        if (eol.safe === false) {
          rejectedVersions.push({ version: v, reason: 'imminent-eol', eolDate: eol.eolDate, remainingDays: eol.remainingDays });
          return false;
        }
        const pubIso = versionTs[v];
        if (enforceCooldown && !isKev && pubIso) {
          const pubMs = Date.parse(pubIso);
          const ageHours = Number.isNaN(pubMs) ? null : (nowMs - pubMs) / (1000 * 60 * 60);
          if (ageHours !== null && ageHours < minReleaseAgeHours) {
            rejectedVersions.push({ version: v, reason: `cooldown-lt-${minReleaseAgeHours}h`, ageHours: Math.max(0, Math.round(ageHours)) });
            return false;
          }
        }
        return true;
      })
      .sort(compareVersions);

    if (newerSafe.length === 0) {
      return {
        reg,
        rejectedVersions,
        newerSafe,
        candidateModels: []
      };
    }

    // Prefer same-major versions first (highest first, up to 3 probes), then next-major only if needed
    const sameMajor = newerSafe.filter((v) => parseVersion(v).major === installedP.major).reverse();
    const nextMajor = newerSafe.filter((v) => parseVersion(v).major > installedP.major).reverse();
    const probeList = [...sameMajor.slice(0, 3), ...nextMajor.slice(0, 2)];

    // Fetch candidate effective POM models in parallel (1 round-trip instead of 5 sequential hops!)
    const candidateModels = await Promise.all(
      probeList.map(async (candVer) => {
        const stubGraph = {
          parent: { ...parentArtifact, version: candVer },
          importedBoms: [],
          properties: {}
        };
        const newModel = await resolveEffectivePomChainAsync(stubGraph, {
          m2RepoDir,
          pomMap,
          nexusUrl,
          nexusUrls,
          diskCacheDir,
          fetchImpl,
          pomFetchFn,
          signal
        });
        return { candVer, newModel };
      })
    );
    return { reg, rejectedVersions, newerSafe, candidateModels };
  };

  let fleetBundle;
  if (parentDiscoveryCache && typeof nexusQueryFn !== 'function' && typeof pomFetchFn !== 'function') {
    if (parentDiscoveryCache.has(fleetLookupKey)) {
      fleetBundle = await parentDiscoveryCache.get(fleetLookupKey);
    } else {
      const p = resolveFleetCandidates();
      parentDiscoveryCache.set(fleetLookupKey, p);
      try {
        fleetBundle = await p;
      } catch (err) {
        parentDiscoveryCache.delete(fleetLookupKey);
        throw err;
      }
    }
  } else {
    fleetBundle = await resolveFleetCandidates();
  }

  const { reg, rejectedVersions, newerSafe, candidateModels } = fleetBundle;

  if (newerSafe.length === 0) {
    return {
      found: false,
      availability: 'NO_NEWER_SAFE_PARENT_IN_NEXUS',
      candidate: null,
      rejectedVersions,
      queriedVersionsCount: (reg?.availableVersions || []).length,
      reason: `No newer non-quarantined EOL-safe version of ${pkgKey} above ${installedVer} found in Nexus.`
    };
  }

  const evaluateCandidate = ({ candVer, newModel }) => {
    const diff = diffEffectiveParentModels(
      currentEffectiveModel || { parent: parentArtifact, effectiveManagedVersions: {} },
      newModel
    );
    const subsumed = [];
    for (const f of childFindings || []) {
      const minFix = f.minFixedVersion || (f.fixedVersions?.length ? [...f.fixedVersions].sort(compareVersions)[0] : null);
      if (!f.packageKey || !minFix) continue;
      const managedVer =
        newModel.effectiveManagedVersions[f.packageKey] ||
        Object.entries(newModel.effectiveManagedVersions).find(
          ([k]) => k.toLowerCase() === String(f.packageKey).toLowerCase()
        )?.[1] ||
        null;
      if (managedVer && compareVersions(managedVer, minFix) >= 0) {
        subsumed.push({ cveId: f.cveId, packageKey: f.packageKey, resolvedVersion: managedVer });
      }
    }
    return {
      packageKey: pkgKey,
      fromVersion: installedVer,
      targetVersion: candVer,
      isSameMajor: parseVersion(candVer).major === installedP.major,
      subsumed,
      subsumedCount: subsumed.length,
      diff,
      effectiveModel: newModel
    };
  };

  let bestSameMajor = null;
  let bestMajor = null;
  for (const item of candidateModels) {
    const res = evaluateCandidate(item);
    if (res.subsumedCount === 0) continue;
    if (res.isSameMajor && !res.diff.javaMajorBump && !res.diff.jakartaTransition) {
      if (!bestSameMajor || res.subsumedCount > bestSameMajor.subsumedCount) bestSameMajor = res;
      if (bestSameMajor.subsumedCount === childFindings.length) break;
    } else if (!bestMajor || res.subsumedCount > bestMajor.subsumedCount) {
      bestMajor = res;
    }
  }

  const chosen = bestSameMajor || bestMajor;
  if (!chosen) {
    return {
      found: false,
      availability: 'NEWER_PARENT_DOES_NOT_FIX_CVES',
      candidate: null,
      latestNexusVersion: newerSafe[newerSafe.length - 1],
      reason: `Newer ${pkgKey} versions exist in Nexus (up to ${newerSafe[newerSafe.length - 1]}), but none subsume the open child CVEs.`
    };
  }

  return {
    found: true,
    availability: 'IN_NEXUS',
    recommendedTier: chosen.isSameMajor && chosen.diff.impactLevel !== 'PARENT_MAJOR_MIGRATION' ? 'TIER_1_QUICK_WIN' : 'TIER_2_TRACK_D_MAJOR',
    candidate: chosen,
    rejectedVersions,
    reason: `Published ${pkgKey}@${chosen.targetVersion} in Nexus subsumes ${chosen.subsumedCount}/${childFindings.length} child CVE(s) (${chosen.diff.impactLevel}).`
  };
}

/**
 * Recursively scans root `pom.xml` AND all multi-module `<modules>/<module>/pom.xml` files for stale
 * child overrides that would silently downgrade an upgraded Parent POM or imported BOM:
 *   1. `PROPERTY` — ANY property bound in `effectiveNewParentModel.managedOriginMap` (or cohesive family)
 *   2. `DEPENDENCY_MANAGEMENT` — explicit child `<dependencyManagement>` pin `<= newParentManagedVer`
 *   3. `IMPORTED_BOM` — stale child cohesive family BOM `<scope>import</scope>` `<= newParentManagedVer`
 *   4. `DIRECT_DEPENDENCY_VERSION` — explicit `<dependencies><dependency><version>` `<= newParentManagedVer`
 *      (preserving CI-friendly `${revision}`, `${sha1}`, `${changelist}`, `${project.version}`!)
 */
export function findAllStaleOverridesRecursive(
  repoDir,
  {
    upgradedBom,
    effectiveNewParentModel = null,
    bomMatrix = null,
    overlayDir = null,
    m2RepoDir = undefined
  } = {}
) {
  if (!repoDir || !upgradedBom?.packageKey || !upgradedBom?.targetVersion) return [];
  const rootPomPath = path.join(repoDir, 'pom.xml');
  if (!fs.existsSync(rootPomPath)) return [];

  const localManaged =
    effectiveNewParentModel?.effectiveManagedVersions &&
    Object.keys(effectiveNewParentModel.effectiveManagedVersions).length > 0
      ? effectiveNewParentModel.effectiveManagedVersions
      : resolveManagedVersionsFromLocalPom(
          upgradedBom.packageKey,
          upgradedBom.targetVersion,
          m2RepoDir ? { m2RepoDir } : {}
        );
  const matrix = bomMatrix || loadBomManagedMatrix(overlayDir);
  const managedMap = localManaged || matrix[upgradedBom.packageKey]?.[upgradedBom.targetVersion] || null;
  if (!managedMap || Object.keys(managedMap).length === 0) return [];

  const managedLower = new Map(Object.entries(managedMap).map(([k, v]) => [k.toLowerCase(), { key: k, version: v }]));

  // Map every property name bound by the new parent model (INHERITED_PROPERTY or INHERITED_BOM_PROPERTY) to its effective version
  const parentPropVersions = new Map();
  for (const origin of Object.values(effectiveNewParentModel?.managedOriginMap || {})) {
    if (
      (origin.originKind === 'INHERITED_PROPERTY' || origin.originKind === 'INHERITED_BOM_PROPERTY') &&
      origin.propName &&
      origin.version
    ) {
      parentPropVersions.set(origin.propName, origin.version);
    }
  }
  // Also map cohesive family properties
  for (const [k, v] of Object.entries(managedMap)) {
    const fam = resolveCohesiveBomFamily(k);
    if (fam?.springBootProperty && !parentPropVersions.has(fam.springBootProperty)) {
      parentPropVersions.set(fam.springBootProperty, v);
    }
  }

  const stale = [];
  const reactorPoms = collectReactorPomFiles(repoDir);

  for (const modEntry of reactorPoms) {
    // Only scrub modules that actually inherit from the root parent chain (never scrub an unrelated
    // sub-project listed in `<modules>` that points to a completely different external `<parent>`!)
    if (!modEntry.inheritsFromRootChain) continue;
    const raw = modEntry.pomText;
    const clean = stripXmlComments(raw);
    const bomGraph = modEntry.bomGraph;
    const normRel = modEntry.relPomPath;

    // 1. Stale <properties> (any parent-bound property OR cohesive family property <= new parent managed version)
    for (const [propName, propVal] of Object.entries(bomGraph.properties || {})) {
      if (CI_FRIENDLY_VERSION_PROPS.has(propName)) continue;
      const parentVer = parentPropVersions.get(propName);
      if (parentVer && propVal && !propVal.includes('${') && compareVersions(propVal, parentVer) <= 0) {
        stale.push({
          file: normRel,
          kind: 'PROPERTY',
          propertyName: propName,
          staleVersion: propVal,
          parentManagedVersion: parentVer,
          reason: `Stale property <${propName}>${propVal}</${propName}> in ${normRel} would downgrade ${upgradedBom.packageKey}@${upgradedBom.targetVersion} (${parentVer}).`
        });
      }
    }

    // 2. Stale <dependencyManagement> explicit overrides
    for (const dmOv of bomGraph.managedOverrides || []) {
      const hit = managedLower.get(dmOv.packageKey.toLowerCase());
      if (hit && dmOv.version && dmOv.version !== 'managed' && !dmOv.version.includes('${') && compareVersions(dmOv.version, hit.version) <= 0) {
        stale.push({
          file: normRel,
          kind: 'DEPENDENCY_MANAGEMENT',
          packageKey: dmOv.packageKey,
          staleVersion: dmOv.version,
          parentManagedVersion: hit.version,
          reason: `Stale <dependencyManagement> pin ${dmOv.packageKey}@${dmOv.version} in ${normRel} is <= upgraded parent version ${hit.version}.`
        });
      }
    }

    // 3. Stale imported family BOMs in child <dependencyManagement>
    for (const imp of bomGraph.importedBoms || []) {
      if (imp.packageKey.toLowerCase() === upgradedBom.packageKey.toLowerCase()) continue;
      const fam = COHESIVE_BOM_FAMILIES.find(
        (f) => f.familyBom && `${f.familyBom.group}:${f.familyBom.artifact}`.toLowerCase() === imp.packageKey.toLowerCase()
      );
      if (!fam) continue;
      const parentFamVer = Object.entries(managedMap).find(([k]) => resolveCohesiveBomFamily(k)?.id === fam.id)?.[1];
      if (parentFamVer && imp.version && !imp.version.includes('${') && compareVersions(imp.version, parentFamVer) <= 0) {
        stale.push({
          file: normRel,
          kind: 'IMPORTED_BOM',
          packageKey: imp.packageKey,
          staleVersion: imp.version,
          parentManagedVersion: parentFamVer,
          reason: `Stale child family BOM import ${imp.packageKey}@${imp.version} in ${normRel} is <= upgraded parent managed version ${parentFamVer}.`
        });
      }
    }

    // 4. Stale explicit <version> tags directly inside <dependencies> (Maven Rule #1: beats parent DM!)
    const directDeps = parseDirectDependenciesFromPom(clean, bomGraph.properties || {});
    for (const dep of directDeps) {
      if (!dep.rawVersion) continue;
      if (dep.propName && CI_FRIENDLY_VERSION_PROPS.has(dep.propName)) continue;
      if (!dep.version || dep.version.includes('${')) continue;
      const hit = managedLower.get(dep.packageKey.toLowerCase());
      if (hit && compareVersions(dep.version, hit.version) <= 0) {
        stale.push({
          file: normRel,
          kind: 'DIRECT_DEPENDENCY_VERSION',
          packageKey: dep.packageKey,
          staleVersion: dep.version,
          rawVersion: dep.rawVersion,
          parentManagedVersion: hit.version,
          reason: `Explicit <version>${dep.rawVersion}</version> on ${dep.packageKey} in ${normRel} overrides upgraded parent (${hit.version}); strip redundant <version> to inherit.`
        });
      }
    }
  }

  return stale;
}

/**
 * Generates a ready-to-apply Parent POM patch proposal for external/Platform-owned corporate parents
 * (Case 3 deduplicated `PLATFORM_PARENT_BOM_ESCALATION` ticket) showing exact XML mutations,
 * affected downstream repo count, and total CVE leverage multiplier.
 */
export function generateExternalParentPatchProposal({
  parentKey,
  currentVersion,
  suggestedNextVersion = null,
  childFixes = [],
  effectiveParentModel = null,
  affectedRepos = []
} = {}) {
  const [groupId = 'com.org', artifactId = 'parent-pom'] = String(parentKey || '').split(':');
  const nextVer =
    suggestedNextVersion ||
    (() => {
      const p = parseVersion(currentVersion || '1.0.0');
      return `${p.major}.${p.minor}.${p.patch + 1}`;
    })();

  // Deduplicate desired child upgrades to highest requested target version per packageKey
  const byPkg = new Map();
  let totalFindingsCleared = 0;
  for (const item of childFixes || []) {
    totalFindingsCleared += Number(item.findingCount || 1);
    const k = String(item.packageKey || '').trim();
    if (!k || !item.targetVersion) continue;
    const prev = byPkg.get(k);
    if (!prev || compareVersions(item.targetVersion, prev.targetVersion) > 0) {
      byPkg.set(k, {
        packageKey: k,
        fromVersion: item.installedVersion || effectiveParentModel?.effectiveManagedVersions?.[k] || 'managed',
        targetVersion: item.targetVersion,
        cveIds: Array.from(new Set([...(prev?.cveIds || []), ...(item.cveIds || (item.cveId ? [item.cveId] : []))]))
      });
    }
  }

  const propPatches = [];
  const dmPatches = [];
  const seenProps = new Set();
  for (const fix of byPkg.values()) {
    const origin = effectiveParentModel?.managedOriginMap?.[fix.packageKey] || null;
    if (origin?.originKind === 'INHERITED_PROPERTY' && origin.propName) {
      if (!seenProps.has(origin.propName)) {
        seenProps.add(origin.propName);
        propPatches.push({
          propertyName: origin.propName,
          fromVersion: origin.version || fix.fromVersion,
          targetVersion: fix.targetVersion,
          cveIds: fix.cveIds
        });
      }
    } else {
      const fam = resolveCohesiveBomFamily(fix.packageKey);
      if (fam?.familyBom) {
        const bomKey = `${fam.familyBom.group}:${fam.familyBom.artifact}`;
        if (!dmPatches.some((d) => d.packageKey === bomKey)) {
          dmPatches.push({
            kind: 'BOM_IMPORT',
            packageKey: bomKey,
            groupId: fam.familyBom.group,
            artifactId: fam.familyBom.artifact,
            targetVersion: fix.targetVersion,
            cveIds: fix.cveIds
          });
        }
      } else {
        const [dg, da] = fix.packageKey.split(':');
        dmPatches.push({
          kind: 'DEPENDENCY_PIN',
          packageKey: fix.packageKey,
          groupId: dg,
          artifactId: da,
          targetVersion: fix.targetVersion,
          cveIds: fix.cveIds
        });
      }
    }
  }

  const xmlLines = [
    `<!-- Proposed Patch for ${groupId}:${artifactId} (${currentVersion} -> ${nextVer}) -->`,
    `<!-- Resolves ${totalFindingsCleared} CVE finding(s) across ${affectedRepos.length} downstream repo(s) (${affectedRepos.length}x fleet leverage) -->`
  ];
  if (propPatches.length > 0) {
    xmlLines.push('<properties>');
    for (const p of propPatches) {
      xmlLines.push(`  <!-- Fixes ${p.cveIds.join(', ')} (${p.fromVersion} -> ${p.targetVersion}) -->`);
      xmlLines.push(`  <${p.propertyName}>${p.targetVersion}</${p.propertyName}>`);
    }
    xmlLines.push('</properties>');
  }
  if (dmPatches.length > 0) {
    xmlLines.push('<dependencyManagement>');
    xmlLines.push('  <dependencies>');
    for (const d of dmPatches) {
      xmlLines.push(`    <!-- Fixes ${d.cveIds.join(', ')} -->`);
      xmlLines.push('    <dependency>');
      xmlLines.push(`      <groupId>${d.groupId}</groupId>`);
      xmlLines.push(`      <artifactId>${d.artifactId}</artifactId>`);
      xmlLines.push(`      <version>${d.targetVersion}</version>`);
      if (d.kind === 'BOM_IMPORT') {
        xmlLines.push('      <type>pom</type>');
        xmlLines.push('      <scope>import</scope>');
      }
      xmlLines.push('    </dependency>');
    }
    xmlLines.push('  </dependencies>');
    xmlLines.push('</dependencyManagement>');
  }

  return {
    parentKey: `${groupId}:${artifactId}`,
    scmRepoUrl: effectiveParentModel?.scmRepoUrl || null,
    currentVersion,
    suggestedNextVersion: nextVer,
    affectedReposCount: affectedRepos.length,
    affectedRepos: affectedRepos.slice(0, 50),
    totalFindingsCleared,
    leverageMultiplier: Math.max(1, affectedRepos.length),
    propertyPatches: propPatches,
    dependencyManagementPatches: dmPatches,
    proposedPomPatchXml: xmlLines.join('\n')
  };
}
