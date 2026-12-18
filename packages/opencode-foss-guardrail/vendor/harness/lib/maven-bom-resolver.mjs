import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { compareVersions, parseVersion } from './sca-normalizer.mjs';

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

function parsePropertiesBlock(cleanPom) {
  const props = {};
  const propBlock = cleanPom.match(/<properties>([\s\S]*?)<\/properties>/);
  if (propBlock) {
    for (const m of propBlock[1].matchAll(/<([a-zA-Z0-9._-]+)>([^<]+)<\/\1>/g)) {
      props[m[1]] = m[2].trim();
    }
  }
  return props;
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

/**
 * Loads optional custom corporate BOM version matrix overlays (`bom-matrix.json`) and merges
 * with the built-in Spring Boot BOM matrix.
 */
export function loadBomManagedMatrix(overlayDir = null) {
  const merged = JSON.parse(JSON.stringify(DEFAULT_BOM_MANAGED_MATRIX));
  for (const dir of [process.env.FOSS_CATALOG_DIR, overlayDir].filter(Boolean)) {
    const file = path.join(dir, 'bom-matrix.json');
    if (fs.existsSync(file)) {
      try {
        const custom = JSON.parse(fs.readFileSync(file, 'utf8'));
        for (const [bomKey, versions] of Object.entries(custom || {})) {
          merged[bomKey] = { ...(merged[bomKey] || {}), ...versions };
        }
      } catch {
        // Ignore malformed custom bom-matrix.json
      }
    }
  }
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
  components = [],
  childPackageKey,
  targetVersion,
  lockedParent = null
}) {
  const pkg = String(childPackageKey || '').trim();
  const [group = '', artifact = ''] = pkg.includes(':') ? pkg.split(':') : [pkg, ''];
  const family = resolveCohesiveBomFamily(pkg);
  const targetParsed = targetVersion ? parseVersion(targetVersion) : null;
  const bootLine = detectSpringBootLine(bomGraph, components);
  const javaVersion = bomGraph?.javaVersion || null;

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

  // Recommend cohesive family property or BOM override when applicable
  const usesSpringBootParent =
    Boolean(bootLine) ||
    Boolean(bomGraph?.parent?.packageKey?.includes('spring-boot')) ||
    (bomGraph?.importedBoms || []).some((b) => b.packageKey.includes('spring-boot-dependencies'));

  let recommendedOverrideMode = 'TRANSITIVE_DEPENDENCY_MANAGEMENT';
  let recommendedProperty = null;
  if (family?.springBootProperty && usesSpringBootParent) {
    recommendedOverrideMode = 'BOM_FAMILY_PROPERTY_OVERRIDE';
    recommendedProperty = family.springBootProperty;
  } else if (family?.familyBom) {
    recommendedOverrideMode = 'BOM_FAMILY_IMPORT_OVERRIDE';
  }

  return {
    compatible: true,
    reason: lockedParent
      ? `Binary-compatible tactical override while parent ${lockedParent.packageKey}@${lockedParent.version} awaits upgrade.`
      : null,
    requiredParentTrack: null,
    family,
    recommendedOverrideMode,
    recommendedProperty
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
 * Parent POM / BOM inside `~/.m2/repository` (handling inherited `<parent>` POMs, `<properties>`,
 * and `<scope>import</scope>` BOMs at 0 LLM tokens — replacing the 5-version hardcoded matrix!).
 */
export function resolveManagedVersionsFromLocalPom(
  packageKey,
  version,
  { m2RepoDir = process.env.MAVEN_REPO_LOCAL || path.join(os.homedir(), '.m2', 'repository'), maxDepth = 4 } = {}
) {
  if (!packageKey || !version || !String(packageKey).includes(':')) return null;
  const cacheKey = `${m2RepoDir}::${packageKey}@${version}`;
  if (_localPomManagedCache.has(cacheKey)) return _localPomManagedCache.get(cacheKey);

  const visited = new Set();
  const walkPom = (pkgKey, ver, depth) => {
    if (depth > maxDepth || !pkgKey || !ver || !pkgKey.includes(':')) return { props: {}, managed: {} };
    const id = `${pkgKey}@${ver}`;
    if (visited.has(id)) return { props: {}, managed: {} };
    visited.add(id);

    const [g, a] = pkgKey.split(':');
    const pomPath = path.join(m2RepoDir, ...g.split('.'), a, ver, `${a}-${ver}.pom`);
    if (!fs.existsSync(pomPath)) return { props: {}, managed: {} };

    let raw;
    try {
      raw = fs.readFileSync(pomPath, 'utf8');
    } catch {
      return { props: {}, managed: {} };
    }
    const clean = stripXmlComments(raw);
    const localProps = parsePropertiesBlock(clean);
    localProps['project.version'] = ver;
    localProps['project.groupId'] = g;

    let mergedProps = {};
    let mergedManaged = {};

    // 1. Inherit from <parent> POM first
    const parentMatch = clean.match(/<parent>([\s\S]*?)<\/parent>/);
    if (parentMatch) {
      const pg = parentMatch[1].match(/<groupId>([^<]+)<\/groupId>/)?.[1]?.trim();
      const pa = parentMatch[1].match(/<artifactId>([^<]+)<\/artifactId>/)?.[1]?.trim();
      const pv = parentMatch[1].match(/<version>([^<]+)<\/version>/)?.[1]?.trim();
      if (pg && pa && pv && !pv.includes('${')) {
        const parentRes = walkPom(`${pg}:${pa}`, pv, depth + 1);
        mergedProps = { ...parentRes.props };
        mergedManaged = { ...parentRes.managed };
      }
    }

    // Local properties override parent properties
    mergedProps = { ...mergedProps, ...localProps };

    // 2. Parse <dependencyManagement> entries (both direct pins & <scope>import</scope> BOMs)
    const dmMatch = clean.match(/<dependencyManagement>([\s\S]*?)<\/dependencyManagement>/);
    if (dmMatch) {
      const depRe = /<dependency>([\s\S]*?)<\/dependency>/g;
      for (const m of dmMatch[1].matchAll(depRe)) {
        const block = m[1];
        const dg = resolveNestedProps(block.match(/<groupId>([^<]+)<\/groupId>/)?.[1]?.trim() || '', mergedProps);
        const da = resolveNestedProps(block.match(/<artifactId>([^<]+)<\/artifactId>/)?.[1]?.trim() || '', mergedProps);
        const dv = resolveNestedProps(block.match(/<version>([^<]+)<\/version>/)?.[1]?.trim() || '', mergedProps);
        const scope = (block.match(/<scope>([^<]+)<\/scope>/)?.[1] || '').trim().toLowerCase();
        const type = (block.match(/<type>([^<]+)<\/type>/)?.[1] || '').trim().toLowerCase();
        if (!dg || !da || !dv || dv.includes('${')) continue;
        if (scope === 'import' && type === 'pom') {
          const impRes = walkPom(`${dg}:${da}`, dv, depth + 1);
          for (const [ik, iv] of Object.entries(impRes.managed)) {
            if (!mergedManaged[ik]) mergedManaged[ik] = iv;
          }
        } else {
          mergedManaged[`${dg}:${da}`] = dv;
        }
      }
    }

    return { props: mergedProps, managed: mergedManaged };
  };

  const result = walkPom(packageKey, version, 0);
  const finalMap = Object.keys(result.managed).length > 0 ? result.managed : null;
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
