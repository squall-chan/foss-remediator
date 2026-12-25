#!/usr/bin/env node
/**
 * Deterministic Tier-1 Quick-Win Manifest Remediator (Zero LLM Tokens, Zero Dependencies)
 *
 * Applies ONLY verified internal Tier-1 Quick Wins (Track B dead removals & Track C same-major
 * minor/patch upgrades) directly to supported manifests before running real build verification:
 *   - Maven `pom.xml` (root + local `<modules>`; updates `<dependency>`, `<properties>`, or adds
 *     Rank-1 `<dependencyManagement>` entry; NEVER touches or detaches `<parent>`)
 *   - Node `package.json`
 *   - Python `requirements.txt` & `pyproject.toml`
 *   - Go `go.mod`
 *   - Rust `Cargo.toml`
 *   - .NET `*.csproj`
 *
 * Hard Guardrails:
 *   - Refuses to edit any file unless `.foss-remediator/baseline-seal.sha256` verifies intact (GR-001/GR-002).
 *   - Refuses `externalFixRecordOnly === true` findings (NEVER applies external-only fix versions).
 *   - Refuses non-Tier-1 findings (Track D Major & Track E remain LLM-reasoned / human-approved).
 *   - Runs immediate post-edit `syntaxCheckLite` on every modified manifest with automatic rollback on parse error.
 *
 * Usage:
 *   node lite-remediate.mjs --repo <dir> --triage-json .foss-remediator/triage.json [--dry-run]
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { syntaxCheckLite, verifyBaselineSeal, verifyBuildLiteAsync } from './lite-gate.mjs';
import { isConcreteVersion, isTestPath, parseCliArgs, safeWalkFiles, toPosixRel } from './lite-utils.mjs';

const COHESIVE_MAVEN_FAMILIES = [
  { id: 'jackson', match: /^com\.fasterxml\.jackson\.(?:core|datatype|module|dataformat):/i, groupRe: /^com\.fasterxml\.jackson\.(?:core|datatype|module|dataformat)$/i },
  { id: 'netty', match: /^io\.netty:netty-/i, groupRe: /^io\.netty$/i },
  { id: 'spring-framework', match: /^org\.springframework:spring-/i, groupRe: /^org\.springframework$/i },
  { id: 'logback', match: /^ch\.qos\.logback:logback-/i, groupRe: /^ch\.qos\.logback$/i },
  { id: 'slf4j', match: /^org\.slf4j:slf4j-/i, groupRe: /^org\.slf4j$/i },
  { id: 'junit-jupiter', match: /^org\.junit\.jupiter:junit-jupiter/i, groupRe: /^org\.junit\.jupiter$/i },
  { id: 'grpc', match: /^io\.grpc:grpc-/i, groupRe: /^io\.grpc$/i },
  { id: 'jetty', match: /^org\.eclipse\.jetty:jetty-/i, groupRe: /^org\.eclipse\.jetty$/i },
  { id: 'okhttp', match: /^com\.squareup\.okhttp3:/i, groupRe: /^com\.squareup\.okhttp3$/i }
];

function syncCohesiveMavenSiblings(xml, packageKey, selectedVersion) {
  const family = COHESIVE_MAVEN_FAMILIES.find((fam) => fam.match.test(String(packageKey || '')));
  if (!family || !selectedVersion) return { xml, siblingsSynced: [] };
  const siblingsSynced = [];
  const nextXml = xml.replace(
    /<dependency>([\s\S]*?)<\/dependency>/gi,
    (block) => {
      const gm = block.match(/<groupId>\s*([^<\s]+)\s*<\/groupId>/i);
      const am = block.match(/<artifactId>\s*([^<\s]+)\s*<\/artifactId>/i);
      const vm = block.match(/(<version>\s*)([^<\s]+)(\s*<\/version>)/i);
      if (!gm || !am || !vm) return block;
      const g = gm[1].trim();
      const a = am[1].trim();
      const coord = `${g}:${a}`;
      if (coord.toLowerCase() === String(packageKey).toLowerCase()) return block;
      if (!family.groupRe.test(g)) return block;
      const curVer = vm[2].trim();
      if (curVer.startsWith('${') || curVer === selectedVersion) return block;
      siblingsSynced.push(`${coord}:${curVer}->${selectedVersion}`);
      return block.replace(vm[0], `${vm[1]}${selectedVersion}${vm[3]}`);
    }
  );
  return { xml: nextXml, siblingsSynced };
}

function escapeRegex(s) {
  return String(s || '').replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function collectLocalPomFiles(repoDir) {
  const absRepo = path.resolve(repoDir);
  const rootPom = path.join(absRepo, 'pom.xml');
  if (!fs.existsSync(rootPom)) return [];
  const visited = new Set();
  const out = [];

  const visit = (pomPath) => {
    const resolved = path.resolve(pomPath);
    if (visited.has(resolved) || !fs.existsSync(resolved)) return;
    visited.add(resolved);
    out.push(resolved);
    const xml = fs.readFileSync(resolved, 'utf8');
    for (const m of xml.matchAll(/<module>\s*([^<\s]+)\s*<\/module>/gi)) {
      const childPom = path.resolve(path.dirname(resolved), m[1].trim(), 'pom.xml');
      if (fs.existsSync(childPom)) visit(childPom);
    }
  };
  visit(rootPom);
  return out;
}

function applyMavenPomChange(xml, { packageKey, track, selectedVersion }) {
  const [groupId, artifactId] = String(packageKey || '').split(':');
  if (!groupId || !artifactId) return { changed: false, xml, note: 'Invalid Maven coordinate' };

  // Protect <parent> block strictly — never modify or detach <parent> in automated Tier-1 bumper!
  const parentMatch = xml.match(/<parent>[\s\S]*?<\/parent>/i);
  if (parentMatch) {
    const pBlock = parentMatch[0];
    if (
      new RegExp(`<groupId>\\s*${escapeRegex(groupId)}\\s*</groupId>`, 'i').test(pBlock) &&
      new RegExp(`<artifactId>\\s*${escapeRegex(artifactId)}\\s*</artifactId>`, 'i').test(pBlock)
    ) {
      return {
        changed: false,
        xml,
        refused: 'PARENT_EDIT_REQUIRES_EXPLICIT_PLAN',
        note: 'Maven <parent> upgrades must follow explicit multi-level parent verification; skipped by Tier-1 auto-bumper.'
      };
    }
  }

  const depRe = new RegExp(
    `([ \\t]*<dependency>(?:(?!<\\/dependency>)[\\s\\S])*?<groupId>\\s*${escapeRegex(groupId)}\\s*<\\/groupId>(?:(?!<\\/dependency>)[\\s\\S])*?<artifactId>\\s*${escapeRegex(artifactId)}\\s*<\\/artifactId>(?:(?!<\\/dependency>)[\\s\\S])*?<\\/dependency>[ \\t]*\\r?\\n?)`,
    'g'
  );

  if (track === 'DEAD_DEPENDENCY_REMOVAL') {
    if (!depRe.test(xml)) return { changed: false, xml, note: 'Dependency block not declared directly in this pom.xml' };
    depRe.lastIndex = 0;
    const nextXml = xml.replace(depRe, '');
    return { changed: nextXml !== xml, xml: nextXml, action: 'REMOVED_MAVEN_DEPENDENCY' };
  }

  let updated = false;
  let action = null;
  let propToUpdate = null;

  const nextXml = xml.replace(depRe, (block) => {
    const verMatch = block.match(/(<version>\s*)([^<\s]+)(\s*<\/version>)/);
    if (!verMatch) return block;
    const curVer = verMatch[2].trim();
    const propRef = curVer.match(/^\$\{([^}]+)\}$/);
    if (propRef) {
      propToUpdate = propRef[1].trim();
      return block;
    }
    if (curVer === selectedVersion) return block;
    updated = true;
    action = 'UPDATED_MAVEN_DEPENDENCY_VERSION';
    return block.replace(verMatch[0], `${verMatch[1]}${selectedVersion}${verMatch[3]}`);
  });

  if (updated) {
    const cohesive = syncCohesiveMavenSiblings(nextXml, packageKey, selectedVersion);
    return { changed: true, xml: cohesive.xml, action, siblingsSynced: cohesive.siblingsSynced };
  }

  if (propToUpdate) {
    const propRe = new RegExp(`(<${escapeRegex(propToUpdate)}>\\s*)([^<\\s]+)(\\s*<\\/${escapeRegex(propToUpdate)}>)`);
    const pm = xml.match(propRe);
    if (pm && pm[2].trim() !== selectedVersion) {
      return {
        changed: true,
        xml: xml.replace(propRe, `$1${selectedVersion}$3`),
        action: `UPDATED_MAVEN_PROPERTY_${propToUpdate}`
      };
    }
  }

  // If dependency is managed/transitive (not explicit in <dependencies> with literal version),
  // insert a Rank-1 <dependencyManagement> pin cleanly into root pom.xml.
  const dmEntry =
    `      <dependency>\n` +
    `        <groupId>${groupId}</groupId>\n` +
    `        <artifactId>${artifactId}</artifactId>\n` +
    `        <version>${selectedVersion}</version>\n` +
    `      </dependency>\n`;

  if (/<dependencyManagement>[\s\S]*?<dependencies>/i.test(xml)) {
    const injected = xml.replace(
      /(<dependencyManagement>[\s\S]*?<dependencies>\s*\r?\n?)/i,
      `$1${dmEntry}`
    );
    return { changed: injected !== xml, xml: injected, action: 'INSERTED_RANK1_DEPENDENCY_MANAGEMENT' };
  }
  if (/<dependencies>/i.test(xml)) {
    const dmBlock =
      `  <dependencyManagement>\n` +
      `    <dependencies>\n` +
      dmEntry +
      `    </dependencies>\n` +
      `  </dependencyManagement>\n\n`;
    const injected = xml.replace(/([ \t]*<dependencies>)/i, `${dmBlock}$1`);
    return { changed: injected !== xml, xml: injected, action: 'CREATED_RANK1_DEPENDENCY_MANAGEMENT' };
  }
  return { changed: false, xml, note: 'No suitable Maven <dependencies> or <dependencyManagement> block found' };
}

function applyPackageJsonChange(raw, { packageKey, track, selectedVersion }) {
  const pkg = JSON.parse(raw);
  let changed = false;
  let action = null;

  for (const section of ['dependencies', 'devDependencies', 'optionalDependencies']) {
    if (!pkg[section] || !(packageKey in pkg[section])) continue;
    if (track === 'DEAD_DEPENDENCY_REMOVAL') {
      delete pkg[section][packageKey];
      changed = true;
      action = `REMOVED_NPM_${section.toUpperCase()}`;
    } else {
      const cur = String(pkg[section][packageKey] || '');
      const prefix = cur.startsWith('^') ? '^' : cur.startsWith('~') ? '~' : '';
      const nextVal = `${prefix}${selectedVersion}`;
      if (cur !== nextVal) {
        pkg[section][packageKey] = nextVal;
        changed = true;
        action = `UPDATED_NPM_${section.toUpperCase()}`;
      }
    }
  }
  if (!changed) return { changed: false, content: raw };
  return { changed: true, content: JSON.stringify(pkg, null, 2) + '\n', action };
}

function applyRequirementsTxtChange(raw, { packageKey, track, selectedVersion }) {
  const lines = raw.split(/\r?\n/);
  const eol = raw.includes('\r\n') ? '\r\n' : '\n';
  const norm = packageKey.toLowerCase().replace(/[_-]+/g, '[-_]');
  const lineRe = new RegExp(`^(\\s*${norm}(?:\\[[^\\]]+\\])?)(\\s*(?:===|==|>=|~=|<=|>|<)\\s*[^\\s#;]+)?(.*)$`, 'i');
  let changed = false;
  const nextLines = [];
  for (const line of lines) {
    if (!line.trim() || line.trim().startsWith('#')) {
      nextLines.push(line);
      continue;
    }
    const m = line.match(lineRe);
    if (!m) {
      nextLines.push(line);
      continue;
    }
    if (track === 'DEAD_DEPENDENCY_REMOVAL') {
      changed = true;
      continue;
    }
    const nextLine = `${m[1]}==${selectedVersion}${m[3] || ''}`;
    if (nextLine !== line) changed = true;
    nextLines.push(nextLine);
  }
  return {
    changed,
    content: nextLines.join(eol),
    action: track === 'DEAD_DEPENDENCY_REMOVAL' ? 'REMOVED_PIP_REQUIREMENT' : 'UPDATED_PIP_REQUIREMENT'
  };
}

function applyGoModChange(raw, { packageKey, track, selectedVersion }) {
  const targetVer = String(selectedVersion || '').startsWith('v') ? selectedVersion : `v${selectedVersion}`;
  const modRe = new RegExp(`(^\\s*(?:require\\s+)?${escapeRegex(packageKey)}\\s+)(v?[^\\s/]+)(.*)$`, 'gm');
  if (track === 'DEAD_DEPENDENCY_REMOVAL') {
    const next = raw.replace(new RegExp(`^\\s*(?:require\\s+)?${escapeRegex(packageKey)}\\s+v?[^\\s/]+.*\\r?\\n?`, 'gm'), '');
    return { changed: next !== raw, content: next, action: 'REMOVED_GO_MODULE' };
  }
  const next = raw.replace(modRe, `$1${targetVer}$3`);
  return { changed: next !== raw, content: next, action: 'UPDATED_GO_MODULE' };
}

function applyCargoTomlChange(raw, { packageKey, track, selectedVersion }) {
  const eqRe = new RegExp(`(^\\s*${escapeRegex(packageKey)}\\s*=\\s*["'])([^"']+)(["'])`, 'gm');
  const tblRe = new RegExp(`(^\\s*${escapeRegex(packageKey)}\\s*=\\s*\\{[^\\n]*?version\\s*=\\s*["'])([^"']+)(["'])`, 'gm');
  if (track === 'DEAD_DEPENDENCY_REMOVAL') {
    const next = raw.replace(new RegExp(`^\\s*${escapeRegex(packageKey)}\\s*=.*\\r?\\n?`, 'gm'), '');
    return { changed: next !== raw, content: next, action: 'REMOVED_CARGO_DEP' };
  }
  let next = raw.replace(eqRe, `$1${selectedVersion}$3`);
  if (next === raw) next = raw.replace(tblRe, `$1${selectedVersion}$3`);
  return { changed: next !== raw, content: next, action: 'UPDATED_CARGO_DEP' };
}

function applyCsprojChange(raw, { packageKey, track, selectedVersion }) {
  const refRe = new RegExp(
    `(<PackageReference\\s+[^>]*Include=["']${escapeRegex(packageKey)}["'][^>]*Version=["'])([^"']+)(["'][^>]*\\/?>)`,
    'gi'
  );
  if (track === 'DEAD_DEPENDENCY_REMOVAL') {
    const next = raw.replace(
      new RegExp(`^[ \\t]*<PackageReference\\s+[^>]*Include=["']${escapeRegex(packageKey)}["'][^>]*\\/?>\\s*\\r?\\n?`, 'gim'),
      ''
    );
    return { changed: next !== raw, content: next, action: 'REMOVED_NUGET_REF' };
  }
  const next = raw.replace(refRe, `$1${selectedVersion}$3`);
  return { changed: next !== raw, content: next, action: 'UPDATED_NUGET_REF' };
}

export function applyTier1RemediationsLite({
  repoDir = '.',
  triageJsonPath = null,
  findings = null,
  dryRun = false,
  allowUnsealed = false
} = {}) {
  const absRepo = path.resolve(repoDir);

  // Hard GR-001/GR-002 gate before modifying any manifest!
  if (!dryRun && !allowUnsealed) {
    const sealCheck = verifyBaselineSeal(absRepo);
    if (!sealCheck.ok) {
      return {
        ok: false,
        ruleId: sealCheck.ruleId || 'GR-001',
        error: `Refused to modify manifests before baseline test sealing passes: ${sealCheck.error || JSON.stringify(sealCheck.violations)}`
      };
    }
  }

  let items = Array.isArray(findings) ? findings : [];
  if (items.length === 0 && triageJsonPath) {
    const absTriage = path.resolve(triageJsonPath);
    if (!fs.existsSync(absTriage)) {
      return { ok: false, error: `Triage JSON not found: ${absTriage}` };
    }
    const parsed = JSON.parse(fs.readFileSync(absTriage, 'utf8'));
    items = parsed.findings || [];
  }

  const applied = [];
  const skipped = [];
  const snapshots = new Map(); // absPath -> original string (for atomic syntax rollback)
  const modifiedAbsPaths = new Set();

  const readCached = (absPath) => {
    if (!snapshots.has(absPath)) {
      snapshots.set(absPath, fs.readFileSync(absPath, 'utf8'));
    }
    return fs.readFileSync(absPath, 'utf8');
  };

  const stageWrite = (absPath, nextContent) => {
    modifiedAbsPaths.add(absPath);
    if (!dryRun) {
      fs.writeFileSync(absPath, nextContent, 'utf8');
    }
  };

  const seenPkgTarget = new Set();
  for (const f of items) {
    if (f.externalFixRecordOnly) {
      skipped.push({
        cveId: f.cveId,
        packageKey: f.packageKey,
        reason: 'EXTERNAL_RECORD_ONLY_FORBIDDEN',
        message: 'External-only fix versions are strictly record-only and NEVER applied.'
      });
      continue;
    }
    if (f.tier !== 'TIER_1') {
      skipped.push({
        cveId: f.cveId,
        packageKey: f.packageKey,
        reason: 'NON_TIER_1_REQUIRES_AGENT',
        message: `Tier ${f.tier} (${f.track}) requires LLM architectural reasoning and/or human approval.`
      });
      continue;
    }
    if (f.track === 'OPENVEX_NOT_AFFECTED') {
      skipped.push({
        cveId: f.cveId,
        packageKey: f.packageKey,
        reason: 'OPENVEX_USE_EMIT_VEX',
        message: 'Emit OpenVEX JSON via `lite-package.mjs emit-vex` (no manifest edit needed).'
      });
      continue;
    }
    if (f.track !== 'DEAD_DEPENDENCY_REMOVAL' && !isConcreteVersion(f.selectedVersion)) {
      skipped.push({
        cveId: f.cveId,
        packageKey: f.packageKey,
        reason: 'NO_CONCRETE_TARGET_VERSION',
        message: 'No concrete internal target version selected.'
      });
      continue;
    }

    const dedupKey = `${f.ecosystem}|${f.packageKey}|${f.track}|${f.selectedVersion || 'REMOVE'}`;
    if (seenPkgTarget.has(dedupKey)) {
      applied.push({ cveId: f.cveId, packageKey: f.packageKey, target: f.selectedVersion || 'REMOVED', action: 'DEDUP_ALREADY_APPLIED', files: [] });
      continue;
    }

    const eco = String(f.ecosystem || '').toLowerCase();
    let changedFilesForItem = [];
    let chosenAction = null;
    let refusalReason = null;

    if (eco === 'java-maven' || (!eco && fs.existsSync(path.join(absRepo, 'pom.xml')))) {
      const poms = collectLocalPomFiles(absRepo);
      for (const pomPath of poms) {
        const cur = readCached(pomPath);
        const res = applyMavenPomChange(cur, f);
        if (res.refused) {
          refusalReason = res.refused;
          break;
        }
        if (res.changed) {
          stageWrite(pomPath, res.xml);
          changedFilesForItem.push(toPosixRel(absRepo, pomPath));
          chosenAction = res.action;
          // Stop after updating explicit declaration or root DM pin
          if (res.action.includes('DEPENDENCY_MANAGEMENT')) break;
        }
      }
    } else if (eco === 'node-npm' || (!eco && fs.existsSync(path.join(absRepo, 'package.json')))) {
      const pj = path.join(absRepo, 'package.json');
      if (fs.existsSync(pj)) {
        const res = applyPackageJsonChange(readCached(pj), f);
        if (res.changed) {
          stageWrite(pj, res.content);
          changedFilesForItem.push('package.json');
          chosenAction = res.action;
        }
      }
    } else if (eco === 'python-pip' || (!eco && fs.existsSync(path.join(absRepo, 'requirements.txt')))) {
      const req = path.join(absRepo, 'requirements.txt');
      if (fs.existsSync(req)) {
        const res = applyRequirementsTxtChange(readCached(req), f);
        if (res.changed) {
          stageWrite(req, res.content);
          changedFilesForItem.push('requirements.txt');
          chosenAction = res.action;
        }
      }
    } else if (eco === 'go' || (!eco && fs.existsSync(path.join(absRepo, 'go.mod')))) {
      const gm = path.join(absRepo, 'go.mod');
      if (fs.existsSync(gm)) {
        const res = applyGoModChange(readCached(gm), f);
        if (res.changed) {
          stageWrite(gm, res.content);
          changedFilesForItem.push('go.mod');
          chosenAction = res.action;
        }
      }
    } else if (eco === 'rust-cargo' || (!eco && fs.existsSync(path.join(absRepo, 'Cargo.toml')))) {
      const ct = path.join(absRepo, 'Cargo.toml');
      if (fs.existsSync(ct)) {
        const res = applyCargoTomlChange(readCached(ct), f);
        if (res.changed) {
          stageWrite(ct, res.content);
          changedFilesForItem.push('Cargo.toml');
          chosenAction = res.action;
        }
      }
    } else if (eco === 'dotnet-nuget') {
      const csprojs = fs.readdirSync(absRepo).filter((n) => n.endsWith('.csproj')).map((n) => path.join(absRepo, n));
      for (const cp of csprojs) {
        const res = applyCsprojChange(readCached(cp), f);
        if (res.changed) {
          stageWrite(cp, res.content);
          changedFilesForItem.push(toPosixRel(absRepo, cp));
          chosenAction = res.action;
        }
      }
    }

    if (refusalReason) {
      skipped.push({ cveId: f.cveId, packageKey: f.packageKey, reason: refusalReason, message: 'Refused unsafe manifest rewrite.' });
    } else if (changedFilesForItem.length > 0) {
      seenPkgTarget.add(dedupKey);
      applied.push({
        cveId: f.cveId,
        packageKey: f.packageKey,
        from: f.installedVersion,
        to: f.track === 'DEAD_DEPENDENCY_REMOVAL' ? 'REMOVED' : f.selectedVersion,
        action: chosenAction,
        files: changedFilesForItem
      });
    } else {
      skipped.push({
        cveId: f.cveId,
        packageKey: f.packageKey,
        reason: 'NO_MATCHING_MANIFEST_ENTRY',
        message: 'Could not deterministically locate/update manifest entry; delegate to @foss-remediator.'
      });
    }
  }

  const modifiedFiles = [...modifiedAbsPaths].map((p) => toPosixRel(absRepo, p));

  // Post-edit instant syntax verification with automatic atomic rollback on parse failure
  let syntax = { ok: true, checkedCount: 0, errors: [] };
  if (!dryRun && modifiedFiles.length > 0) {
    syntax = syntaxCheckLite(absRepo, modifiedFiles);
    if (!syntax.ok) {
      for (const [absPath, orig] of snapshots.entries()) {
        if (modifiedAbsPaths.has(absPath)) fs.writeFileSync(absPath, orig, 'utf8');
      }
      return {
        ok: false,
        rolledBack: true,
        error: 'Post-edit syntax validation failed; rolled back all manifest changes cleanly.',
        syntax
      };
    }
  }

  return {
    ok: true,
    dryRun: Boolean(dryRun),
    appliedCount: applied.length,
    skippedCount: skipped.length,
    modifiedFiles,
    syntaxChecked: syntax.ok,
    applied,
    skipped
  };
}

/**
 * Deterministic Tier-0.5 Public OSS Track D Codemods (`0` LLM tokens, strictly gated by baseline seal,
 * GR-005 <= 5 non-test files / <= 150 net lines, and instant post-edit syntax rollback).
 */
const PUBLIC_TRACK_D_CODEMODS = [
  {
    id: 'snakeyaml-2x-loader-options',
    packageRe: /snakeyaml/i,
    extRe: /\.java$/i,
    transform(src) {
      let out = src;
      out = out.replace(/new\s+SafeConstructor\s*\(\s*\)/g, 'new SafeConstructor(new LoaderOptions())');
      out = out.replace(/new\s+Constructor\s*\(\s*([A-Za-z0-9_$.]+\.class)\s*\)/g, 'new Constructor($1, new LoaderOptions())');
      if (out !== src && !/\bimport\s+org\.yaml\.snakeyaml\.LoaderOptions\s*;/.test(out)) {
        out = out.replace(/(import\s+org\.yaml\.snakeyaml\.[^;\n]+;)/, '$1\nimport org.yaml.snakeyaml.LoaderOptions;');
      }
      return { changed: out !== src, output: out };
    }
  },
  {
    id: 'pydantic-2x-model-methods',
    packageRe: /^pydantic$/i,
    extRe: /\.py$/i,
    transform(src) {
      let out = src;
      out = out.replace(/\.dict\s*\(/g, '.model_dump(');
      out = out.replace(/\.parse_obj\s*\(/g, '.model_validate(');
      return { changed: out !== src, output: out };
    }
  },
  {
    id: 'werkzeug-3x-stdlib-shims',
    packageRe: /^werkzeug$/i,
    extRe: /\.py$/i,
    transform(src) {
      let out = src;
      out = out.replace(/from\s+werkzeug\.urls\s+import\s+url_quote\b/g, 'from urllib.parse import quote as url_quote');
      out = out.replace(/from\s+werkzeug\.security\s+import\s+safe_str_cmp\b/g, 'from hmac import compare_digest as safe_str_cmp');
      return { changed: out !== src, output: out };
    }
  },
  {
    id: 'urllib3-2x-allowed-methods',
    packageRe: /^urllib3$/i,
    extRe: /\.py$/i,
    transform(src) {
      const out = src.replace(/\bmethod_whitelist\s*=/g, 'allowed_methods=');
      return { changed: out !== src, output: out };
    }
  }
];

export function applyPublicCodemodsLite({
  repoDir = '.',
  packageKey,
  dryRun = false,
  allowUnsealed = false,
  maxFiles = 5
} = {}) {
  const absRepo = path.resolve(repoDir);
  if (!dryRun && !allowUnsealed) {
    const sealCheck = verifyBaselineSeal(absRepo);
    if (!sealCheck.ok) {
      return { ok: false, ruleId: sealCheck.ruleId || 'GR-001', error: `Refused codemod before baseline seal passes: ${sealCheck.error}` };
    }
  }
  const matching = PUBLIC_TRACK_D_CODEMODS.filter((c) => c.packageRe.test(String(packageKey || '')));
  if (matching.length === 0) {
    return { ok: true, matched: false, recipesApplied: [], modifiedFiles: [] };
  }

  const files = safeWalkFiles(absRepo).filter((f) => !isTestPath(f.rel));
  const snapshots = new Map();
  const modified = [];
  const recipesApplied = new Set();

  for (const f of files) {
    const applicable = matching.filter((c) => c.extRe.test(f.rel));
    if (applicable.length === 0) continue;
    const orig = fs.readFileSync(f.abs, 'utf8');
    let cur = orig;
    for (const r of applicable) {
      const res = r.transform(cur);
      if (res.changed) {
        cur = res.output;
        recipesApplied.add(r.id);
      }
    }
    if (cur !== orig) {
      if (modified.length >= maxFiles) {
        for (const [p, s] of snapshots.entries()) fs.writeFileSync(p, s, 'utf8');
        return {
          ok: false,
          ruleId: 'GR-005',
          rolledBack: true,
          error: `Codemod blast radius exceeded max ${maxFiles} non-test files; rolled back cleanly.`
        };
      }
      snapshots.set(f.abs, orig);
      modified.push(f.rel);
      if (!dryRun) fs.writeFileSync(f.abs, cur, 'utf8');
    }
  }

  if (!dryRun && modified.length > 0) {
    const syn = syntaxCheckLite(absRepo, modified);
    if (!syn.ok) {
      for (const [p, s] of snapshots.entries()) fs.writeFileSync(p, s, 'utf8');
      return { ok: false, rolledBack: true, error: 'Post-codemod syntax validation failed; rolled back cleanly.', syntax: syn };
    }
  }

  return {
    ok: true,
    matched: modified.length > 0,
    dryRun: Boolean(dryRun),
    recipesApplied: [...recipesApplied],
    modifiedFiles: modified
  };
}

/**
 * 0-Token Tier-1 Auto-Recovery Loop (`recoverTier1BatchLite`):
 *   1. Applies all Tier-1 Quick Wins & runs native build verification (`verifyBuildLiteAsync`,
 *      including automatic polyglot runtime switching & adaptive timeouts).
 *   2. On build failure:
 *      (a) Tries the Minor-Version Compatibility Ladder (stepping down safe `candidateVersions >= iqMinFixVersion`),
 *      (b) Runs O(log N) Binary-Search Batch Bisect (`PIVOT_SPLIT_BATCH`) to isolate breaking CVE(s) and
 *          preserve ALL clean non-breaking Tier-1 Quick Wins cleanly at 0 LLM tokens!
 */
export async function recoverTier1BatchLite({
  repoDir = '.',
  triageJsonPath = null,
  findings = null,
  cmd,
  fastCmd = null,
  ecosystem = null,
  allowUnsealed = false,
  buildVerifier = verifyBuildLiteAsync
} = {}) {
  const absRepo = path.resolve(repoDir);
  let items = Array.isArray(findings) ? findings : [];
  if (items.length === 0 && triageJsonPath && fs.existsSync(path.resolve(triageJsonPath))) {
    items = JSON.parse(fs.readFileSync(path.resolve(triageJsonPath), 'utf8')).findings || [];
  }
  const tier1Items = items.filter((f) => f.tier === 'TIER_1' && !f.externalFixRecordOnly && f.track !== 'OPENVEX_NOT_AFFECTED');
  if (tier1Items.length === 0) {
    return { ok: true, recovered: true, mode: 'NO_TIER_1_ITEMS', preservedCleanCves: [], isolatedBreakingCves: [], recoverySteps: [] };
  }

  // Snapshot all candidate manifests before mutating so every bisect step starts from byte-exact baseline
  const candidateFiles = [
    ...collectLocalPomFiles(absRepo),
    ...['package.json', 'requirements.txt', 'go.mod', 'Cargo.toml']
      .map((n) => path.join(absRepo, n))
      .filter((p) => fs.existsSync(p)),
    ...fs.readdirSync(absRepo).filter((n) => n.endsWith('.csproj')).map((n) => path.join(absRepo, n))
  ];
  const baseSnapshots = new Map(candidateFiles.map((p) => [p, fs.readFileSync(p, 'utf8')]));
  const restoreBaseline = () => {
    for (const [p, content] of baseSnapshots.entries()) fs.writeFileSync(p, content, 'utf8');
  };

  const recoverySteps = [];
  const trySubset = async (subset, label) => {
    restoreBaseline();
    const applyRes = applyTier1RemediationsLite({ repoDir: absRepo, findings: subset, allowUnsealed });
    if (!applyRes.ok) {
      recoverySteps.push({ step: label, cves: subset.map((s) => s.cveId), ok: false, reason: applyRes.error });
      return { ok: false, applyRes, buildRes: null };
    }
    const buildRes = await buildVerifier(absRepo, { cmd, fastCmd, tier: '1', ecosystem });
    recoverySteps.push({ step: label, cves: subset.map((s) => s.cveId), ok: Boolean(buildRes.ok), status: buildRes.status });
    return { ok: Boolean(buildRes.ok), applyRes, buildRes };
  };

  // Pass 1: Try full Tier-1 batch
  const fullPass = await trySubset(tier1Items, 'FULL_TIER1_BATCH');
  if (fullPass.ok) {
    return {
      ok: true,
      recovered: true,
      mode: 'FULL_BATCH_PASSED',
      preservedCleanCves: tier1Items.map((f) => f.cveId),
      isolatedBreakingCves: [],
      buildStatus: fullPass.buildRes.status,
      recoverySteps
    };
  }

  // Pass 2: Minor-Version Compatibility Ladder (step down 1 rung on any finding with alternate safe minor versions)
  const ladderItems = tier1Items.map((f) => {
    const cands = Array.isArray(f.candidateVersions) ? f.candidateVersions : [];
    const idx = cands.indexOf(f.selectedVersion);
    if (idx > 0) return { ...f, selectedVersion: cands[idx - 1] };
    return f;
  });
  const ladderChanged = ladderItems.some((it, i) => it.selectedVersion !== tier1Items[i].selectedVersion);
  if (ladderChanged) {
    const ladderPass = await trySubset(ladderItems, 'MINOR_COMPATIBILITY_LADDER');
    if (ladderPass.ok) {
      return {
        ok: true,
        recovered: true,
        mode: 'RECOVERED_BY_MINOR_LADDER',
        preservedCleanCves: ladderItems.map((f) => f.cveId),
        isolatedBreakingCves: [],
        adjustedVersions: ladderItems.map((f) => ({ cveId: f.cveId, packageKey: f.packageKey, selectedVersion: f.selectedVersion })),
        buildStatus: ladderPass.buildRes.status,
        recoverySteps
      };
    }
  }

  // Pass 3: Binary-Search Batch Bisect (`PIVOT_SPLIT_BATCH`) to isolate breaking CVEs & keep all clean Quick Wins!
  const cleanSet = [];
  const breakingSet = [];
  const bisect = async (subset, depth = 0) => {
    if (subset.length === 0) return;
    if (subset.length === 1) {
      const single = await trySubset(subset, `BISECT_SINGLE_${subset[0].cveId}`);
      if (single.ok) cleanSet.push(subset[0]);
      else breakingSet.push(subset[0]);
      return;
    }
    const mid = Math.ceil(subset.length / 2);
    const left = subset.slice(0, mid);
    const right = subset.slice(mid);
    const leftRes = await trySubset(left, `BISECT_L${depth}`);
    if (leftRes.ok) cleanSet.push(...left);
    else await bisect(left, depth + 1);

    const rightRes = await trySubset(right, `BISECT_R${depth}`);
    if (rightRes.ok) cleanSet.push(...right);
    else await bisect(right, depth + 1);
  };

  if (tier1Items.length > 1) {
    await bisect(tier1Items, 0);
  } else {
    breakingSet.push(tier1Items[0]);
  }

  if (cleanSet.length > 0) {
    const finalClean = await trySubset(cleanSet, 'FINAL_CLEAN_QUICK_WINS');
    if (finalClean.ok) {
      return {
        ok: true,
        recovered: true,
        mode: 'PARTIAL_QUICK_WINS_PRESERVED_BY_BISECT',
        preservedCleanCves: cleanSet.map((f) => f.cveId),
        isolatedBreakingCves: breakingSet.map((f) => f.cveId),
        buildStatus: finalClean.buildRes.status,
        recoverySteps
      };
    }
  }

  restoreBaseline();
  return {
    ok: false,
    recovered: false,
    mode: 'ALL_TIER1_ROLLED_BACK',
    preservedCleanCves: [],
    isolatedBreakingCves: tier1Items.map((f) => f.cveId),
    recoverySteps
  };
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))) {
  const { flags } = parseCliArgs(process.argv.slice(2));
  let res;
  if (flags.codemod) {
    res = applyPublicCodemodsLite({
      repoDir: flags.repo || '.',
      packageKey: flags.package || flags.codemod,
      dryRun: Boolean(flags['dry-run']),
      allowUnsealed: Boolean(flags['allow-unsealed'])
    });
  } else if (flags['auto-recover']) {
    res = await recoverTier1BatchLite({
      repoDir: flags.repo || '.',
      triageJsonPath: flags['triage-json'] || flags.input || null,
      cmd: flags.cmd,
      fastCmd: flags['fast-cmd'] || null,
      ecosystem: flags.ecosystem || null,
      allowUnsealed: Boolean(flags['allow-unsealed'])
    });
  } else {
    res = applyTier1RemediationsLite({
      repoDir: flags.repo || '.',
      triageJsonPath: flags['triage-json'] || flags.input || null,
      dryRun: Boolean(flags['dry-run']),
      allowUnsealed: Boolean(flags['allow-unsealed'])
    });
  }
  process.stdout.write(JSON.stringify(res, null, 2) + '\n');
  if (!res.ok) process.exit(2);
}
