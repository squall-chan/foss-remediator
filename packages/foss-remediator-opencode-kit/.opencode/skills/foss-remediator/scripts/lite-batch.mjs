#!/usr/bin/env node
/**
 * Bounded Local Multi-Repo Batch Runner (Parent-POM-First Waves + Shared Single-Flight Cache)
 *
 * Zero-dependency, stateless, local multi-repo orchestrator for squad-scale execution:
 *   1. Parent-POM-First Topological Wave Ordering: inspects each local Maven `pom.xml`
 *      `<groupId>:<artifactId>` and `<parent>` coordinates to run local Parent/BOM repos in Wave 0
 *      and downstream consumer repos in Wave 1+ (cycle-safe, never deadlocks).
 *   2. Bounded Async Concurrency (default 2-4 workers) sharing a single-flight in-memory request
 *      cache (`createRequestCache`) so identical `(ecosystem, packageKey)` Nexus & EOL lookups run ONCE.
 *   3. Emits a concise, strictly factual table-format `BATCH_REMEDIATION_SUMMARY.md` (zero guessed RAG
 *      colors or Value Streams) alongside per-repo `.foss-remediator/{scan,triage}.json` artifacts.
 *
 * Usage:
 *   node lite-batch.mjs --repos <dir1,dir2,...> [--concurrency 3] [--nexus-urls <urls>]
 *                       [--reports-map <jsonPath>] [--out-dir /workspace/batch-summary] [--offline]
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { detectEcosystem, runLiteScan } from './lite-scan.mjs';
import { extractScaRowsFromJson, parseSimpleCsv, runLiteTriage } from './lite-triage.mjs';
import { createRequestCache, mapWithConcurrency, parseCliArgs, slugifyRepo } from './lite-utils.mjs';

function readPomCoordsLite(repoDir) {
  const pomPath = path.join(path.resolve(repoDir), 'pom.xml');
  if (!fs.existsSync(pomPath)) return { selfKey: null, parentKey: null };
  const raw = fs.readFileSync(pomPath, 'utf8').replace(/<!--[\s\S]*?-->/g, '');
  const parentMatch = raw.match(/<parent>([\s\S]*?)<\/parent>/i);
  const extract = (block, tag) => block?.match(new RegExp(`<${tag}>\\s*([^<\\s]+)\\s*</${tag}>`, 'i'))?.[1]?.trim() || null;
  const pG = parentMatch ? extract(parentMatch[1], 'groupId') : null;
  const pA = parentMatch ? extract(parentMatch[1], 'artifactId') : null;
  const withoutParent = raw.replace(/<parent>[\s\S]*?<\/parent>/i, '').replace(/<dependencies>[\s\S]*?<\/dependencies>/gi, '');
  const sG = extract(withoutParent, 'groupId') || pG;
  const sA = extract(withoutParent, 'artifactId');
  return {
    selfKey: sG && sA ? `${sG}:${sA}` : null,
    parentKey: pG && pA ? `${pG}:${pA}` : null
  };
}

/**
 * Partitions local repositories into Parent-POM-first topological waves (cycle-safe).
 */
export function buildParentFirstWavesLite(repoEntries = []) {
  const nodes = repoEntries.map((entry, idx) => {
    const repoDir = path.resolve(typeof entry === 'string' ? entry : entry.repoDir);
    const coords = readPomCoordsLite(repoDir);
    return {
      idx,
      repoDir,
      repoSlug: slugifyRepo(repoDir),
      reportPath: typeof entry === 'object' ? entry.reportPath || null : null,
      rows: typeof entry === 'object' ? entry.rows || null : null,
      ecosystem: typeof entry === 'object' ? entry.ecosystem || null : null,
      selfKey: coords.selfKey,
      parentKey: coords.parentKey
    };
  });

  const bySelfKey = new Map();
  for (const n of nodes) {
    if (n.selfKey) bySelfKey.set(n.selfKey.toLowerCase(), n.idx);
  }

  const remaining = new Set(nodes.map((n) => n.idx));
  const resolved = new Set();
  const waves = [];

  while (remaining.size > 0) {
    const wave = [];
    for (const idx of remaining) {
      const n = nodes[idx];
      const depIdx = n.parentKey ? bySelfKey.get(n.parentKey.toLowerCase()) : undefined;
      if (depIdx === undefined || depIdx === idx || resolved.has(depIdx)) {
        wave.push(n);
      }
    }
    if (wave.length === 0) {
      // Break cycle cleanly by scheduling all remaining nodes in the next wave
      for (const idx of remaining) wave.push(nodes[idx]);
    }
    for (const n of wave) {
      remaining.delete(n.idx);
      resolved.add(n.idx);
    }
    waves.push(wave);
  }
  return waves;
}

function loadRowsForRepo(entry) {
  if (Array.isArray(entry.rows)) return entry.rows;
  if (!entry.reportPath || !fs.existsSync(path.resolve(entry.reportPath))) return [];
  const abs = path.resolve(entry.reportPath);
  const raw = fs.readFileSync(abs, 'utf8');
  if (abs.endsWith('.json') || abs.endsWith('.sarif')) {
    return extractScaRowsFromJson(JSON.parse(raw));
  }
  return parseSimpleCsv(raw);
}

export async function runLocalBatchLite({
  repos = [],
  concurrency = Math.min(4, Math.max(2, Math.floor((os.cpus()?.length || 4) / 2))),
  nexusUrls = null,
  offline = false,
  enforceEol = true,
  enforceCooldown = true,
  outDir = null,
  fetchImpl = globalThis.fetch
} = {}) {
  const startedAt = Date.now();
  const waves = buildParentFirstWavesLite(repos);
  const sharedCache = createRequestCache();
  const results = [];

  for (let w = 0; w < waves.length; w++) {
    const waveNodes = waves[w];
    const waveOut = await mapWithConcurrency(waveNodes, concurrency, async (node) => {
      const t0 = Date.now();
      const detected = node.ecosystem ? { ecosystem: node.ecosystem } : detectEcosystem(node.repoDir);
      const rows = loadRowsForRepo(node);
      const scan = runLiteScan({
        repoDir: node.repoDir,
        packages: [...new Set(rows.map((r) => r.packageKey).filter(Boolean))]
      });
      const managedVersionMap = {};
      for (const c of scan?.inventory?.components || []) {
        if (c.packageKey && c.installedVersion) managedVersionMap[c.packageKey] = c.installedVersion;
      }
      const triage = await runLiteTriage({
        rows,
        repoDir: node.repoDir,
        ecosystem: detected.ecosystem || 'java-maven',
        managedVersionMap,
        nexusUrls,
        offline,
        enforceEol,
        enforceCooldown,
        fetchImpl,
        requestCache: sharedCache
      });

      const stateDir = path.join(node.repoDir, '.foss-remediator');
      fs.mkdirSync(stateDir, { recursive: true });
      fs.writeFileSync(path.join(stateDir, 'scan.json'), JSON.stringify(scan, null, 2) + '\n', 'utf8');
      fs.writeFileSync(path.join(stateDir, 'triage.json'), JSON.stringify(triage, null, 2) + '\n', 'utf8');

      const qwExtCount = (triage.findings || []).filter((f) => f.externalFixRecordOnly && f.externalTierCategory === 'EXTERNAL_QUICK_WIN').length;
      const tdExtCount = (triage.findings || []).filter((f) => f.externalFixRecordOnly && f.externalTierCategory === 'EXTERNAL_TRACK_D_MAJOR').length;

      return {
        wave: w,
        repoSlug: node.repoSlug,
        repoDir: node.repoDir,
        ecosystem: detected.ecosystem,
        selfKey: node.selfKey,
        parentKey: node.parentKey,
        totalFindings: triage.totalFindings,
        tier1QuickWins: triage.summary.tier1QuickWins,
        tier2Major: triage.summary.tier2Major,
        tier3NoFix: triage.summary.tier3NoFixOrExternalRecordOnly,
        quickWinsExternal: qwExtCount,
        trackDExternal: tdExtCount,
        durationMs: Date.now() - t0
      };
    });
    results.push(...waveOut);
  }

  const totals = results.reduce(
    (acc, r) => ({
      repos: acc.repos + 1,
      findings: acc.findings + r.totalFindings,
      tier1QuickWins: acc.tier1QuickWins + r.tier1QuickWins,
      tier2Major: acc.tier2Major + r.tier2Major,
      tier3NoFix: acc.tier3NoFix + r.tier3NoFix,
      quickWinsExternal: acc.quickWinsExternal + r.quickWinsExternal,
      trackDExternal: acc.trackDExternal + r.trackDExternal
    }),
    { repos: 0, findings: 0, tier1QuickWins: 0, tier2Major: 0, tier3NoFix: 0, quickWinsExternal: 0, trackDExternal: 0 }
  );

  let summaryPath = null;
  if (outDir) {
    const absOut = path.resolve(outDir);
    fs.mkdirSync(absOut, { recursive: true });
    summaryPath = path.join(absOut, 'BATCH_REMEDIATION_SUMMARY.md');
    const md = [
      '# Local Multi-Repo Batch Remediation Summary',
      '',
      '> **Observed Factual Telemetry Only:** Reflects measured scan & triage counts across local waves (no inferred RAG ratings or Value Stream labels).',
      '',
      '## 1. Batch Execution Totals',
      '',
      '| Metric | Observed Value |',
      '| :--- | :---: |',
      `| Repositories Processed | **${totals.repos}** (across **${waves.length}** Parent-First wave(s)) |`,
      `| Total CVE Findings Triaged | **${totals.findings}** |`,
      `| Tier 1 Internal Quick Wins | **${totals.tier1QuickWins}** |`,
      `| Tier 2 Internal Track D Major | **${totals.tier2Major}** |`,
      `| Tier 3 Track E No-Fix / EOL | **${totals.tier3NoFix}** |`,
      `| \`quick-wins-external\` (Record-Only) | **${totals.quickWinsExternal}** |`,
      `| \`track-D-external\` (Record-Only) | **${totals.trackDExternal}** |`,
      `| Shared Single-Flight Cache Entries | **${sharedCache.size()}** |`,
      `| Wall-Clock Duration | \`${Date.now() - startedAt}ms\` (concurrency=\`${concurrency}\`) |`,
      '',
      '## 2. Per-Repository Wave & Tier Breakdown Table',
      '',
      '| Wave | Repository | Ecosystem | Parent POM | CVEs | Tier 1 | Tier 2 | Tier 3 | `quick-wins-external` | `track-D-external` | Duration |',
      '| :---: | :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |',
      ...results.map(
        (r) =>
          `| ${r.wave} | \`${r.repoSlug}\` | \`${r.ecosystem}\` | \`${r.parentKey || '-'}\` | ${r.totalFindings} | ${r.tier1QuickWins} | ${r.tier2Major} | ${r.tier3NoFix} | ${r.quickWinsExternal} | ${r.trackDExternal} | ${r.durationMs}ms |`
      ),
      ''
    ].join('\n');
    fs.writeFileSync(summaryPath, md, 'utf8');
  }

  return {
    ok: true,
    waveCount: waves.length,
    concurrency,
    sharedCacheEntries: sharedCache.size(),
    durationMs: Date.now() - startedAt,
    totals,
    summaryPath,
    results
  };
}

function parseRepoCatalogCsv(raw) {
  const lines = String(raw || '').replace(/^\uFEFF/, '').split(/\r?\n/).filter((l) => l.trim());
  if (lines.length < 2) return [];
  const headers = lines[0].split(',').map((h) => h.trim().replace(/^"|"$/g, '').toLowerCase().replace(/[^a-z0-9]+/g, '_'));
  return lines.slice(1).map((line) => {
    const vals = line.split(',').map((v) => v.trim().replace(/^"|"$/g, ''));
    const row = {};
    headers.forEach((h, i) => { row[h] = vals[i] ?? ''; });
    return {
      repoDir: row.repo_dir || row.repodir || row.path || row.repo || '',
      reportPath: row.report || row.input_report || row.report_path || null,
      ecosystem: row.ecosystem || null
    };
  }).filter((r) => r.repoDir);
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))) {
  const { flags } = parseCliArgs(process.argv.slice(2));
  let repoEntries = [];
  if (flags['repos-csv'] && fs.existsSync(path.resolve(flags['repos-csv']))) {
    repoEntries = parseRepoCatalogCsv(fs.readFileSync(path.resolve(flags['repos-csv']), 'utf8'));
  } else if (flags.repos) {
    const mapObj = flags['reports-map'] && fs.existsSync(path.resolve(flags['reports-map']))
      ? JSON.parse(fs.readFileSync(path.resolve(flags['reports-map']), 'utf8'))
      : {};
    repoEntries = String(flags.repos)
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)
      .map((d) => ({ repoDir: d, reportPath: mapObj[d] || mapObj[path.basename(d)] || null }));
  }

  const out = await runLocalBatchLite({
    repos: repoEntries,
    concurrency: flags.concurrency ? Number(flags.concurrency) : 3,
    nexusUrls: flags['nexus-urls'] || null,
    offline: Boolean(flags.offline),
    enforceEol: !flags['no-eol'],
    enforceCooldown: !flags['no-cooldown'],
    outDir: flags['out-dir'] || null
  });
  process.stdout.write(JSON.stringify(out, null, 2) + '\n');
}
