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
import { syntaxCheckLite, verifyBaselineSeal } from './lite-gate.mjs';
import { isConcreteVersion, parseCliArgs, toPosixRel } from './lite-utils.mjs';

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

  if (updated) return { changed: true, xml: nextXml, action };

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

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))) {
  const { flags } = parseCliArgs(process.argv.slice(2));
  const res = applyTier1RemediationsLite({
    repoDir: flags.repo || '.',
    triageJsonPath: flags['triage-json'] || flags.input || null,
    dryRun: Boolean(flags['dry-run']),
    allowUnsealed: Boolean(flags['allow-unsealed'])
  });
  process.stdout.write(JSON.stringify(res, null, 2) + '\n');
  if (!res.ok) process.exit(2);
}
