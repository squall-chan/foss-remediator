import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

/**
 * Framework auto-configuration map:
 * Prevents false-positive UNREACHABLE (Track A OpenVEX) when a web/DI framework
 * implicitly wires and executes a library at runtime without explicit user imports.
 */
const FRAMEWORK_AUTOCONFIG_DEPS = {
  'java-maven': {
    frameworkMarkers: ['org.springframework.boot:spring-boot-starter', 'org.springframework.boot:spring-boot-starter-web'],
    implicitPackages: [
      'com.fasterxml.jackson.core:jackson-databind',
      'org.apache.tomcat.embed:tomcat-embed-core',
      'org.springframework:spring-webmvc',
      'org.springframework:spring-web',
      'ch.qos.logback:logback-classic'
    ]
  },
  'java-gradle': {
    frameworkMarkers: ['org.springframework.boot:spring-boot-starter', 'org.springframework.boot:spring-boot-starter-web'],
    implicitPackages: [
      'com.fasterxml.jackson.core:jackson-databind',
      'org.apache.tomcat.embed:tomcat-embed-core',
      'org.springframework:spring-webmvc',
      'ch.qos.logback:logback-classic'
    ]
  },
  'python-pip': {
    frameworkMarkers: ['flask'],
    implicitPackages: ['werkzeug', 'itsdangerous', 'click']
  },
  'node-npm': {
    frameworkMarkers: ['express'],
    implicitPackages: ['body-parser', 'path-to-regexp', 'serve-static', 'send']
  }
};

export function checkFrameworkAutoConfigRisk({ ecosystem, finding, inventory = null }) {
  const spec = FRAMEWORK_AUTOCONFIG_DEPS[ecosystem];
  if (!spec || !finding?.packageKey) return { autoConfigured: false, reason: null };

  const pkgLower = String(finding.packageKey).toLowerCase();
  if (!spec.implicitPackages.some((p) => p.toLowerCase() === pkgLower)) {
    return { autoConfigured: false, reason: null };
  }

  const installedKeys = new Set(
    (inventory?.components || []).map((c) => (c.group ? `${c.group}:${c.name}` : c.name).toLowerCase())
  );
  const matchedFramework = spec.frameworkMarkers.find((m) =>
    Array.from(installedKeys).some((k) => k === m.toLowerCase() || k.startsWith(`${m.toLowerCase()}`))
  );
  if (!matchedFramework) {
    return { autoConfigured: false, reason: null };
  }

  return {
    autoConfigured: true,
    framework: matchedFramework,
    reason: `Framework auto-configuration guard: '${matchedFramework}' implicitly wires '${finding.packageKey}' at runtime even without direct user imports; conservatively upgraded from UNREACHABLE to POTENTIALLY_REACHABLE.`
  };
}

function tryGoVulnCheck(repoDir, cveId, { spawnImpl = spawnSync, timeoutMs = 15000 } = {}) {
  try {
    const res = spawnImpl('govulncheck', ['-json', './...'], {
      cwd: repoDir,
      encoding: 'utf8',
      timeout: timeoutMs,
      shell: false
    });
    if (res.error || !res.stdout) return null;
    const upper = String(cveId || '').toUpperCase();
    const mentionsCve = res.stdout.toUpperCase().includes(upper);
    const hasCallStack = /"frames"\s*:\s*\[/.test(res.stdout);
    return {
      tool: 'govulncheck',
      executed: true,
      reachable: mentionsCve && hasCallStack,
      detail: mentionsCve && hasCallStack
        ? `govulncheck confirmed call-stack reachability for ${upper}`
        : `govulncheck did not find an active call stack for ${upper}`
    };
  } catch {
    return null;
  }
}

function tryJavaJdeps(repoDir, finding, { spawnImpl = spawnSync, timeoutMs = 10000 } = {}) {
  const classesDir = path.join(repoDir, 'target', 'classes');
  if (!fs.existsSync(classesDir)) return null;
  const prefixes = finding?.importPrefixes || [];
  if (prefixes.length === 0) return null;
  try {
    const res = spawnImpl('jdeps', ['-verbose:package', classesDir], {
      cwd: repoDir,
      encoding: 'utf8',
      timeout: timeoutMs,
      shell: false
    });
    if (res.error || res.status !== 0 || !res.stdout) return null;
    const matched = prefixes.some((p) => res.stdout.includes(p));
    return {
      tool: 'jdeps',
      executed: true,
      packageReferencedInBytecode: matched,
      detail: matched
        ? `jdeps bytecode analysis confirmed compiled classes reference ${prefixes.join(', ')}`
        : `jdeps bytecode analysis found 0 references to ${prefixes.join(', ')} in target/classes`
    };
  } catch {
    return null;
  }
}

/**
 * Fault-tolerant reachability enhancer layered on top of the conservative static adapter engine.
 * 1. Applies framework auto-configuration guard (prevents false OpenVEX on implicit Spring/Flask/Express libs)
 * 2. Optionally runs native AST/bytecode reachability tools (`govulncheck`, `jdeps`) when installed & enabled,
 *    silently falling back to the built-in static result whenever tools are absent in restricted environments.
 */
export function enhanceReachability({
  repoDir,
  ecosystem,
  finding,
  baseReachability,
  inventory = null,
  enableNativeTools = false,
  spawnImpl = spawnSync
}) {
  const enhanced = {
    ...baseReachability,
    enhancers: []
  };

  // 1. Framework auto-configuration safety guard
  if (enhanced.status === 'UNREACHABLE') {
    const fw = checkFrameworkAutoConfigRisk({ ecosystem, finding, inventory });
    if (fw.autoConfigured) {
      enhanced.status = 'POTENTIALLY_REACHABLE';
      enhanced.confidence = Math.min(enhanced.confidence ?? 0.8, 0.72);
      enhanced.autoConfigGuard = fw;
      enhanced.enhancers.push({ tool: 'framework-autoconfig-guard', detail: fw.reason });
    }
  }

  // 2. Optional native call-graph / bytecode enhancers (fault-tolerant)
  if (enableNativeTools) {
    if (ecosystem === 'go-mod') {
      const gv = tryGoVulnCheck(repoDir, finding.cveId, { spawnImpl });
      if (gv) {
        enhanced.enhancers.push(gv);
        if (gv.reachable) {
          enhanced.status = 'REACHABLE';
          enhanced.confidence = 0.98;
        }
      }
    } else if (ecosystem === 'java-maven' || ecosystem === 'java-gradle') {
      const jd = tryJavaJdeps(repoDir, finding, { spawnImpl });
      if (jd) {
        enhanced.enhancers.push(jd);
        if (jd.packageReferencedInBytecode && enhanced.status === 'UNREACHABLE' && enhanced.packageReferenceCount === 0) {
          enhanced.status = 'POTENTIALLY_REACHABLE';
          enhanced.confidence = 0.85;
        }
      }
    }
  }

  return enhanced;
}
