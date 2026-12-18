import fs from 'node:fs';
import path from 'node:path';
import { applyDeclarativeRulesToSource } from './codemod-distiller.mjs';
import { buildPlaybookKey, saveMigrationPlaybook, suggestZeroTokenCodemod } from './perf-cache.mjs';
import { normalizeRelPath } from './state-machine.mjs';

const IGNORE_DIRS = new Set([
  '.git',
  'node_modules',
  'target',
  'build',
  'dist',
  '.venv',
  'venv',
  '__pycache__',
  '.foss-remediator',
  '.opencode'
]);

function walkNonTestSourceFiles(repoDir, extensions = []) {
  const extSet = new Set(extensions.map((e) => e.toLowerCase()));
  const out = [];
  const walk = (dir) => {
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const ent of entries) {
      if (IGNORE_DIRS.has(ent.name)) continue;
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) {
        walk(full);
      } else if (ent.isFile()) {
        const rel = normalizeRelPath(path.relative(repoDir, full));
        if (/(?:^|\/)(?:src\/test|tests?|__tests__|spec)\//i.test(rel) || /\.(?:test|spec)\.[^.]+$/i.test(rel)) {
          continue; // Never mutate test files (GR-002)
        }
        const ext = path.extname(ent.name).toLowerCase();
        if (extSet.size === 0 || extSet.has(ext)) {
          out.push({ abs: full, rel });
        }
      }
    }
  };
  walk(repoDir);
  return out;
}

function countLineDelta(before, after) {
  const a = String(before || '').split(/\r?\n/);
  const b = String(after || '').split(/\r?\n/);
  let changed = Math.abs(a.length - b.length);
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i++) {
    if (a[i] !== b[i]) changed += 1;
  }
  return changed;
}

function ensureJavaImport(source, importFqcn) {
  const importStmt = `import ${importFqcn};`;
  if (source.includes(importStmt)) return source;
  const importRe = /^(import\s+[^;]+;\r?\n)/m;
  if (importRe.test(source)) {
    return source.replace(importRe, `$1${importStmt}\n`);
  }
  const pkgRe = /^(package\s+[^;]+;\r?\n)/m;
  if (pkgRe.test(source)) {
    return source.replace(pkgRe, `$1\n${importStmt}\n`);
  }
  return `${importStmt}\n${source}`;
}

const BUILTIN_CODEMOD_RECIPES = [
  {
    id: 'snakeyaml-1-to-2-loader-options',
    tool: 'Built-In Structural AST (SnakeYAML 2.x)',
    ecosystems: ['java-maven', 'java-gradle'],
    extensions: ['.java'],
    matches({ ecosystem, packageKey, installedVersion, targetVersion }) {
      const eco = String(ecosystem || '').toLowerCase();
      const pkg = String(packageKey || '').toLowerCase();
      const fromMajor = Number.parseInt(String(installedVersion || '0').split('.')[0], 10);
      const toMajor = Number.parseInt(String(targetVersion || '0').split('.')[0], 10);
      return eco.startsWith('java') && pkg.includes('snakeyaml') && fromMajor < 2 && toMajor >= 2;
    },
    transform(source) {
      if (!/org\.yaml\.snakeyaml/i.test(source)) return { changed: false, output: source, notes: [] };
      let out = source;
      const notes = [];

      // 1. new SafeConstructor() -> new SafeConstructor(new LoaderOptions())
      const safeRe = /\bnew\s+SafeConstructor\s*\(\s*\)/g;
      if (safeRe.test(out)) {
        out = out.replace(safeRe, 'new SafeConstructor(new LoaderOptions())');
        notes.push('Migrated new SafeConstructor() -> new SafeConstructor(new LoaderOptions())');
      }

      // 2. new Constructor(SomeClass.class) -> new Constructor(SomeClass.class, new LoaderOptions())
      const typedCtorRe = /\bnew\s+Constructor\s*\(\s*([A-Za-z0-9_$.]+\.class)\s*\)/g;
      if (typedCtorRe.test(out)) {
        out = out.replace(typedCtorRe, 'new Constructor($1, new LoaderOptions())');
        notes.push('Migrated new Constructor(Type.class) -> new Constructor(Type.class, new LoaderOptions())');
      }

      // 3. new Constructor() -> new Constructor(new LoaderOptions())
      const emptyCtorRe = /\bnew\s+Constructor\s*\(\s*\)/g;
      if (emptyCtorRe.test(out)) {
        out = out.replace(emptyCtorRe, 'new Constructor(new LoaderOptions())');
        notes.push('Migrated new Constructor() -> new Constructor(new LoaderOptions())');
      }

      if (out !== source) {
        out = ensureJavaImport(out, 'org.yaml.snakeyaml.LoaderOptions');
      }
      return { changed: out !== source, output: out, notes };
    }
  },
  {
    id: 'javax-to-jakarta-namespace',
    tool: 'Built-In Structural AST (Javax -> Jakarta)',
    ecosystems: ['java-maven', 'java-gradle'],
    extensions: ['.java'],
    matches({ ecosystem, packageKey, installedVersion, targetVersion }) {
      const eco = String(ecosystem || '').toLowerCase();
      const pkg = String(packageKey || '').toLowerCase();
      const fromMajor = Number.parseInt(String(installedVersion || '0').split('.')[0], 10);
      const toMajor = Number.parseInt(String(targetVersion || '0').split('.')[0], 10);
      return (
        eco.startsWith('java') &&
        ((pkg.includes('spring-boot') && fromMajor < 3 && toMajor >= 3) || pkg.startsWith('javax.'))
      );
    },
    transform(source) {
      const re = /\bimport\s+javax\.(servlet|persistence|validation|annotation|transaction|ws|xml\.bind)\./g;
      if (!re.test(source)) return { changed: false, output: source, notes: [] };
      const out = source.replace(re, 'import jakarta.$1.');
      return {
        changed: out !== source,
        output: out,
        notes: ['Migrated javax.{servlet,persistence,validation,annotation,transaction,ws,xml.bind} imports to jakarta.*']
      };
    }
  },
  {
    id: 'python-werkzeug-url-quote-compat',
    tool: 'Built-In Structural AST (Werkzeug 3.x URL Quote)',
    ecosystems: ['python-pip'],
    extensions: ['.py'],
    matches({ ecosystem, packageKey, installedVersion, targetVersion }) {
      const eco = String(ecosystem || '').toLowerCase();
      const pkg = String(packageKey || '').toLowerCase();
      const fromMajor = Number.parseInt(String(installedVersion || '0').split('.')[0], 10);
      const toMajor = Number.parseInt(String(targetVersion || '0').split('.')[0], 10);
      return eco.startsWith('python') && (pkg === 'werkzeug' || pkg === 'flask') && fromMajor < 3 && toMajor >= 3;
    },
    transform(source) {
      const re = /^from\s+werkzeug\.urls\s+import\s+url_quote\b/gm;
      if (!re.test(source)) return { changed: false, output: source, notes: [] };
      const out = source.replace(re, 'from urllib.parse import quote as url_quote');
      return {
        changed: out !== source,
        output: out,
        notes: ['Migrated removed werkzeug.urls.url_quote import to stdlib urllib.parse.quote']
      };
    }
  }
];

export function findDeterministicCodemodRecipe({ ecosystem, packageKey, installedVersion, targetVersion, ledger = null } = {}) {
  // 1. Check SQLite Distillation Flywheel (`verified_codemods`) FIRST — 0-token reuse for Repos #2..#500!
  if (ledger && typeof ledger.findVerifiedCodemod === 'function') {
    const fromMajor = Number.parseInt(String(installedVersion || '0').split('.')[0], 10) || 0;
    const toMajor = Number.parseInt(String(targetVersion || '0').split('.')[0], 10) || 0;
    const distilled = ledger.findVerifiedCodemod({ ecosystem, packageKey, fromMajor, toMajor });
    if (distilled && Array.isArray(distilled.operations) && distilled.operations.length > 0) {
      return {
        id: distilled.ruleId,
        tool: `Distilled Declarative Codemod (${distilled.ruleId}, 0-token flywheel)`,
        distilledFromLedger: true,
        ecosystems: [distilled.ecosystem],
        extensions: distilled.extensions || [],
        transform(source) {
          return applyDeclarativeRulesToSource(source, distilled.operations);
        }
      };
    }
  }
  // 2. Built-in zero-dependency structural AST recipes
  for (const recipe of BUILTIN_CODEMOD_RECIPES) {
    if (recipe.matches({ ecosystem, packageKey, installedVersion, targetVersion })) {
      return recipe;
    }
  }
  return null;
}

/**
 * Tier-0.5 Deterministic Codemod Executor:
 * Attempts a zero-token mechanical AST/structural migration inside a snapshot-protected sandbox,
 * enforces blast-radius limits (GR-005) and never-modify-tests (GR-002), runs the real build/test
 * oracle when provided, automatically rolls back on any failure, and promotes verified migrations
 * into the shared-CVE playbook store for sibling repos.
 */
export async function executeDeterministicCodemod({
  repoDir,
  ecosystem,
  packageKey,
  installedVersion,
  targetVersion,
  cveId = null,
  buildProbe = null,
  playbookDir = null,
  ledger = null,
  dryRun = false,
  maxFiles = 5,
  maxLines = 150
} = {}) {
  const recipe = findDeterministicCodemodRecipe({ ecosystem, packageKey, installedVersion, targetVersion, ledger });
  const suggestion = suggestZeroTokenCodemod({ ecosystem, packageKey, installedVersion, targetVersion });

  if (!recipe) {
    return {
      matched: false,
      applied: false,
      tokensUsed: 0,
      recipeId: null,
      suggestion,
      reason: 'No built-in zero-dependency AST codemod recipe matches this upgrade; escalate to external codemod or bounded inferential agent.'
    };
  }

  const files = walkNonTestSourceFiles(repoDir, recipe.extensions);
  const planned = [];
  let totalLinesChanged = 0;

  for (const f of files) {
    const before = fs.readFileSync(f.abs, 'utf8');
    const res = recipe.transform(before);
    if (res.changed) {
      const delta = countLineDelta(before, res.output);
      totalLinesChanged += delta;
      planned.push({
        rel: f.rel,
        abs: f.abs,
        before,
        after: res.output,
        linesChanged: delta,
        notes: res.notes
      });
    }
  }

  if (planned.length === 0) {
    return {
      matched: true,
      applied: false,
      tokensUsed: 0,
      recipeId: recipe.id,
      tool: recipe.tool,
      filesModified: [],
      totalLinesChanged: 0,
      reason: `Recipe ${recipe.id} scanned ${files.length} non-test source file(s) and found 0 matching call sites needing migration.`
    };
  }

  // Deterministic GR-005 blast-radius gate BEFORE writing files
  if (planned.length > maxFiles || totalLinesChanged > maxLines) {
    return {
      matched: true,
      applied: false,
      tokensUsed: 0,
      recipeId: recipe.id,
      tool: recipe.tool,
      blastBudgetExceeded: true,
      filesModified: planned.map((p) => p.rel),
      totalLinesChanged,
      reason: `GR-005: Deterministic codemod ${recipe.id} would touch ${planned.length} file(s) / ${totalLinesChanged} line(s) (budget: <= ${maxFiles} files, <= ${maxLines} lines). Escalate for human review.`
    };
  }

  if (dryRun) {
    return {
      matched: true,
      applied: false,
      dryRun: true,
      tokensUsed: 0,
      recipeId: recipe.id,
      tool: recipe.tool,
      filesModified: planned.map((p) => p.rel),
      totalLinesChanged,
      transformations: planned.flatMap((p) => p.notes.map((n) => `${p.rel}: ${n}`))
    };
  }

  // Apply with atomic rollback protection
  const rollback = () => {
    for (const p of planned) {
      fs.writeFileSync(p.abs, p.before, 'utf8');
    }
  };

  for (const p of planned) {
    fs.writeFileSync(p.abs, p.after, 'utf8');
  }

  let buildPassed = null;
  let buildDetail = null;
  if (typeof buildProbe === 'function') {
    try {
      const res = await buildProbe({ recipeId: recipe.id, filesModified: planned.map((p) => p.rel) });
      buildPassed = Boolean(res?.passed);
      buildDetail = String(res?.error || res?.output || '').slice(0, 300);
      if (!buildPassed) {
        rollback();
        return {
          matched: true,
          applied: false,
          rolledBack: true,
          buildPassed: false,
          buildDetail,
          tokensUsed: 0,
          recipeId: recipe.id,
          tool: recipe.tool,
          filesModified: planned.map((p) => p.rel),
          totalLinesChanged,
          reason: `Deterministic codemod ${recipe.id} failed post-transform build verification and was cleanly rolled back; escalate to @foss-remediator.`
        };
      }
    } catch (err) {
      rollback();
      return {
        matched: true,
        applied: false,
        rolledBack: true,
        buildPassed: false,
        buildDetail: err.message,
        tokensUsed: 0,
        recipeId: recipe.id,
        tool: recipe.tool,
        filesModified: planned.map((p) => p.rel),
        totalLinesChanged,
        reason: `Deterministic codemod ${recipe.id} threw during build verification (${err.message}) and was rolled back.`
      };
    }
  }

  // Save verified migration playbook for sibling repos (0-token flywheel)
  let playbookSaved = null;
  if (playbookDir && buildPassed !== false) {
    const key = buildPlaybookKey({ ecosystem, packageKey, installedVersion, targetVersion });
    playbookSaved = saveMigrationPlaybook(playbookDir, key, {
      cveId,
      ecosystem,
      packageKey,
      installedVersion,
      targetVersion,
      codemodRecipeId: recipe.id,
      codemodTool: recipe.tool,
      verifiedByBuild: buildPassed === true,
      transformations: planned.flatMap((p) => p.notes),
      summary: `Deterministic Tier-0.5 AST codemod ${recipe.id} migrated ${planned.length} file(s) at 0 LLM tokens.`
    });
  }

  if (recipe.distilledFromLedger && ledger && typeof ledger.incrementCodemodHitCount === 'function' && buildPassed !== false) {
    try {
      ledger.incrementCodemodHitCount(recipe.id);
    } catch {
      // non-fatal
    }
  }

  return {
    matched: true,
    applied: true,
    distilledFromLedger: Boolean(recipe.distilledFromLedger),
    rolledBack: false,
    buildPassed,
    buildDetail,
    tokensUsed: 0,
    recipeId: recipe.id,
    tool: recipe.tool,
    filesModified: planned.map((p) => p.rel),
    totalLinesChanged,
    transformations: planned.flatMap((p) => p.notes.map((n) => `${p.rel}: ${n}`)),
    playbookSaved
  };
}
