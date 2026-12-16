import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

import { detectAdapter } from './adapter-loader.mjs';
import { parseOrgRepoCatalogFile } from './csv-intake.mjs';
import { execFileAsync } from './exec-async.mjs';
import { openCyberLedger, resolveLedgerPaths } from './ledger-store.mjs';
import { defaultAppWorker } from './portfolio-orchestrator.mjs';
import {
  AdaptiveConcurrencyController,
  buildPortfolioExecutionPlan,
  executeDagWithAdaptiveConcurrency
} from './portfolio-scheduler.mjs';
import { createPortfolioProgressTracker } from './progress-logger.mjs';
import { acquireRepoAsync, cleanupWorkspaceAsync, slugifyRepoUrl } from './repo-manager.mjs';
import { resolveSonatypeIqServerUrl } from './sdlc-context.mjs';
import { createIqDiscoveryCoordinator } from './sonatype-iq-scanner.mjs';
import { normalizeRelPath } from './state-machine.mjs';

const CYBER_TASKS = new Map();

/**
 * Parses a pure-Markdown Skill (`SKILL.md`) YAML frontmatter so the private Cyber Core Harness
 * can equip external Markdown-only skills without bundling any proprietary JS inside the skill.
 */
export function parseMarkdownSkill(skillMdPath) {
  const abs = path.resolve(skillMdPath);
  if (!fs.existsSync(abs)) return null;
  const raw = fs.readFileSync(abs, 'utf8');
  const fmMatch = raw.match(/^---\r?\n([\s\S]*?)\r?\n---/);
  const meta = {};
  if (fmMatch) {
    for (const line of fmMatch[1].split(/\r?\n/)) {
      const m = line.match(/^([a-zA-Z0-9_-]+)\s*:\s*(.+)$/);
      if (m) {
        meta[m[1].trim()] = m[2].trim().replace(/^["']|["']$/g, '');
      }
    }
  }
  const skillDir = path.dirname(abs);
  const refsDir = path.join(skillDir, 'references');
  const references = fs.existsSync(refsDir)
    ? fs
        .readdirSync(refsDir)
        .filter((f) => f.endsWith('.md'))
        .sort()
    : [];

  return {
    name: meta.name || path.basename(skillDir),
    description: meta.description || '',
    cyberTask: meta.cyber_task || meta.task || (meta.name === 'foss-remediator' ? 'foss-remediation' : meta.name || 'custom'),
    version: meta.version || '1.0.0',
    guardrails: meta.guardrails ? meta.guardrails.split(/[,\s]+/).filter(Boolean) : [],
    skillMdPath: abs,
    skillDir,
    references,
    pureMarkdown: !hasCodeFiles(skillDir)
  };
}

function hasCodeFiles(dir) {
  if (!fs.existsSync(dir)) return false;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (hasCodeFiles(full)) return true;
    } else if (/\.(mjs|cjs|js|ts|py|sh|ps1)$/i.test(entry.name)) {
      return true;
    }
  }
  return false;
}

/**
 * Discovers pure-Markdown skills across one or more skill directories.
 */
export function discoverMarkdownSkills(skillDirs = []) {
  const found = [];
  const seen = new Set();
  for (const dir of skillDirs.filter(Boolean)) {
    const abs = path.resolve(dir);
    if (!fs.existsSync(abs)) continue;
    const directSkill = path.join(abs, 'SKILL.md');
    if (fs.existsSync(directSkill)) {
      const parsed = parseMarkdownSkill(directSkill);
      if (parsed && !seen.has(parsed.name)) {
        seen.add(parsed.name);
        found.push(parsed);
      }
      continue;
    }
    for (const entry of fs.readdirSync(abs, { withFileTypes: true })) {
      if (!entry.isDirectory()) continue;
      const candidate = path.join(abs, entry.name, 'SKILL.md');
      if (fs.existsSync(candidate)) {
        const parsed = parseMarkdownSkill(candidate);
        if (parsed && !seen.has(parsed.name)) {
          seen.add(parsed.name);
          found.push(parsed);
        }
      }
    }
  }
  return found;
}

/**
 * Registers a pluggable Cyber Task driver onto the reusable Core Cyber Harness.
 */
export function registerCyberTask(taskId, driver) {
  const id = String(taskId || '').trim().toLowerCase();
  if (!id) throw new Error('taskId is required');
  CYBER_TASKS.set(id, { id, ...driver });
  return CYBER_TASKS.get(id);
}

export function listCyberTasks() {
  return Array.from(CYBER_TASKS.values()).map((t) => ({
    id: t.id,
    name: t.name,
    description: t.description,
    defaultSkill: t.defaultSkill || null
  }));
}

export function getCyberTask(taskId) {
  return CYBER_TASKS.get(String(taskId || 'foss-remediation').trim().toLowerCase()) || null;
}

async function resolveCommitShaAsync(repoDir) {
  if (!repoDir || !fs.existsSync(repoDir)) return null;
  if (fs.existsSync(path.join(repoDir, '.git'))) {
    try {
      const { stdout } = await execFileAsync('git', ['rev-parse', 'HEAD'], { cwd: repoDir });
      if (stdout.trim()) return stdout.trim();
    } catch {
      // Fallback to manifest/source hash
    }
  }
  const h = crypto.createHash('sha256');
  let hashed = false;
  for (const name of ['pom.xml', 'package.json', 'requirements.txt', 'pyproject.toml', 'go.mod', 'Cargo.toml']) {
    const p = path.join(repoDir, name);
    if (fs.existsSync(p)) {
      h.update(name).update(fs.readFileSync(p));
      hashed = true;
    }
  }
  return hashed ? `manifest:${h.digest('hex').slice(0, 16)}` : null;
}

// ============================================================================
// Built-in Cyber Task #1: `foss-remediation`
// Zero-CVE-input build-time Sonatype IQ discovery -> 5-track best-effort remediation
// ============================================================================
registerCyberTask('foss-remediation', {
  name: 'FOSS Vulnerability Discovery & Minimal-Impact Remediation',
  description:
    'Reads only (git_repo_url, application_id), resolves Sonatype IQ URL from Agent.md, discovers CVEs via language-adapted build-time IQ scans, applies best-effort remediation with mandatory real build verification, and persists daily snapshots & diffs.',
  defaultSkill: 'foss-remediator',
  async executeApp({
    appEntry,
    workDir,
    branch,
    commitSha,
    iqCoordinator,
    options,
    progress
  }) {
    const startedAt = Date.now();
    const det = await detectAdapter(workDir);
    const iqResolved = resolveSonatypeIqServerUrl({
      cliIqUrl: options.iqBaseUrl || null,
      repoDir: workDir,
      orgAgentMdPath: options.orgAgentMdPath || null
    });

    progress?.appStage({
      appName: appEntry.applicationId,
      stage: 'INTEL_TRIAGE',
      detail: `Sonatype IQ build discovery (${det.ecosystem}, server=${iqResolved.url || 'fallback'})`
    });

    const discovery = await iqCoordinator.discoverForApplication({
      repoDir: workDir,
      repoUrl: appEntry.repoUrl,
      ecosystem: det.ecosystem,
      applicationId: appEntry.applicationId,
      appName: appEntry.appName,
      iqServerUrl: iqResolved.url,
      stage: iqResolved.stage || 'build',
      iqEvalMap: options.iqEvalMap || {},
      iqScanExecutor: options.iqScanExecutor || null,
      iqFetchImpl: options.iqFetchImpl,
      offline: Boolean(options.offline)
    });

    const discoveredRows = discovery.discoveredRows || [];

    // Execute our existing 5-track, fail-closed, mandatory-build remediation worker on the discovered CVEs!
    const workerRes = await defaultAppWorker({
      repoUrl: appEntry.repoUrl,
      appName: appEntry.appName || appEntry.applicationId,
      repoDir: workDir,
      branch,
      rows: discoveredRows,
      minEolMonths: options.minEolMonths ?? 3,
      referenceDate: options.snapshotDate,
      applyQuickWins: options.applyQuickWins !== false,
      skipBuildExec: options.skipBuildExec !== false,
      iqBaseUrl: iqResolved.url,
      iqFetchImpl: options.iqFetchImpl,
      confluenceMap: options.confluenceMap || {},
      advisoryMap: options.advisoryMap || {},
      allowLiveAdvisory: Boolean(!options.offline && options.allowLiveAdvisory),
      advisoryFetchImpl: options.advisoryFetchImpl,
      nexusUrl: options.offline ? null : options.nexusUrl || null,
      nexusUrls: options.offline ? null : options.nexusUrls || null,
      nexusVersionMap: options.nexusVersionMap || {},
      nexusFetchImpl: options.nexusFetchImpl,
      sharedAdvisoryCache: options.sharedAdvisoryCache,
      sharedNexusCache: options.sharedNexusCache,
      verifyBuild: options.verifyBuild !== false,
      baselineProbe: options.baselineProbe || null,
      postBuildProbe: options.postBuildProbe || null,
      upstreamOutcomes: options.upstreamOutcomes || {},
      waveIndex: options.waveIndex || 0,
      offline: Boolean(options.offline),
      advisoryCacheDir: options.diskCacheDir || null,
      nexusCacheDir: options.diskCacheDir || null,
      playbookDir: options.playbookDir || null,
      progress
    });

    return {
      ...workerRes,
      applicationId: appEntry.applicationId,
      appName: appEntry.appName || appEntry.applicationId,
      gitRepoUrl: appEntry.repoUrl,
      subpath: appEntry.subpath || null,
      defaultBranch: appEntry.branch || 'main',
      orgUnit: appEntry.orgUnit || null,
      ownerTeam: appEntry.ownerTeam || null,
      iqServerUrl: iqResolved.url,
      iqUrlSource: iqResolved.source,
      iqSecretHygieneWarnings: iqResolved.warnings || [],
      commitSha,
      discoverySource: discovery.discoverySource,
      iqReportId: discovery.reportId,
      iqReportUrl: discovery.reportUrl,
      iqPolicyAction: discovery.policyAction,
      discoveryWarnings: discovery.warnings || [],
      durationMs: Date.now() - startedAt,
      findings: (workerRes.cves || []).map((c) => ({
        ...c,
        findingId: c.cveId,
        resourceKey: c.packageUrl || c.packageKey || 'unknown',
        iqPolicyAction: discoveredRows.find((r) => r.cveId === c.cveId)?.iqPolicyAction || null
      }))
    };
  }
});

// ============================================================================
// Built-in Cyber Task #2: `secret-hygiene`
// Demonstrates equipping a second pure-Markdown Cyber Skill onto the EXACT same Core Harness!
// ============================================================================
const SECRET_RULES = [
  { id: 'SEC-AWS-KEY', severity: 'CRITICAL', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/, title: 'Hardcoded AWS Access Key ID' },
  { id: 'SEC-PRIVATE-KEY', severity: 'CRITICAL', re: /-----BEGIN\s+(?:RSA|EC|DSA|OPENSSH|PGP)?\s*PRIVATE KEY-----/, title: 'Committed Private Key Material' },
  { id: 'SEC-HARDCODED-TOKEN', severity: 'HIGH', re: /\b(?:ghp_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9]{20,})\b/, title: 'Hardcoded API / Platform Token' },
  { id: 'SEC-PASSWORD-LITERAL', severity: 'HIGH', re: /\b(?:db_password|jdbc_password|api_secret|sonatype_iq_password)\s*[:=]\s*["'][^"'$\s]{8,}["']/i, title: 'Hardcoded Credential Literal' }
];

const SECRET_IGNORE_DIRS = new Set(['.git', 'node_modules', 'target', 'build', 'dist', '.venv', 'venv', '.foss-remediator']);

registerCyberTask('secret-hygiene', {
  name: 'Secret & Credential Hygiene Scanner',
  description:
    'Equipped via pure-Markdown secret-hygiene skill; scans org repositories on main for hardcoded credentials, private keys, and tokens, persisting daily snapshots and diffs into the shared Cyber Ledger.',
  defaultSkill: 'secret-hygiene',
  async executeApp({ appEntry, workDir, commitSha, progress }) {
    const startedAt = Date.now();
    progress?.appStage({ appName: appEntry.applicationId, stage: 'INTEL_TRIAGE', detail: 'Scanning repo for exposed secrets' });
    const findings = [];
    const walk = (dir) => {
      if (!fs.existsSync(dir)) return;
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        if (SECRET_IGNORE_DIRS.has(entry.name)) continue;
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          walk(full);
        } else if (entry.isFile() && /\.(java|kt|js|jsx|ts|tsx|mjs|py|yml|yaml|properties|json|env|md|xml|tf|go|cs|rb|php)$/i.test(entry.name)) {
          const rel = normalizeRelPath(path.relative(workDir, full));
          let lines;
          try {
            lines = fs.readFileSync(full, 'utf8').split(/\r?\n/);
          } catch {
            continue;
          }
          for (let i = 0; i < lines.length; i++) {
            const line = lines[i];
            if (/example|placeholder|changeme|dummy|test_only/i.test(line)) continue;
            for (const rule of SECRET_RULES) {
              if (rule.re.test(line)) {
                findings.push({
                  findingId: rule.id,
                  cveId: rule.id,
                  resourceKey: `${rel}:${i + 1}`,
                  packageKey: rel,
                  installedVersion: `L${i + 1}`,
                  targetVersion: 'MOVE_TO_VAULT',
                  severity: rule.severity,
                  kev: false,
                  reachability: 'DIRECT_IN_REPO',
                  track: 'SECRET_ROTATION_REQUIRED',
                  status: 'OPEN',
                  cleared: false,
                  prReady: false
                });
              }
            }
          }
        }
      }
    };
    walk(workDir);

    return {
      applicationId: appEntry.applicationId,
      appName: appEntry.appName || appEntry.applicationId,
      gitRepoUrl: appEntry.repoUrl,
      subpath: appEntry.subpath || null,
      defaultBranch: appEntry.branch || 'main',
      ecosystem: 'polyglot',
      orgUnit: appEntry.orgUnit || null,
      ownerTeam: appEntry.ownerTeam || null,
      commitSha,
      status: 'COMPLETED',
      discoverySource: 'SECRET_HYGIENE_SKILL',
      buildStatus: 'SCAN_COMPLETED',
      buildVerified: true,
      durationMs: Date.now() - startedAt,
      findings,
      cves: findings
    };
  }
});

function parseShardSpec(shardSpec) {
  if (!shardSpec) return null;
  const m = String(shardSpec).trim().match(/^(\d+)\s*\/\s*(\d+)$/);
  if (!m) return null;
  const index = Number.parseInt(m[1], 10);
  const total = Number.parseInt(m[2], 10);
  if (index < 1 || total < 1 || index > total) return null;
  return { index, total };
}

function stableShardBucket(key, total) {
  const digest = crypto.createHash('sha1').update(String(key || '')).digest();
  return (digest.readUInt32BE(0) % total) + 1;
}

/**
 * Organization-Wide Daily Cyber Orchestrator (v3 Core Harness):
 * - Consumes minimal `(git_repo_url, application_id)` catalog (ZERO CVE IDs in input!)
 * - Supports ANY equipped Cyber Task / pure-Markdown skill (`foss-remediation`, `secret-hygiene`, custom)
 * - Runs Event-Driven DAG + CPU/RAM Headroom + Bounded IQ Semaphore + Per-Mirror Mutex + Live Heartbeat
 * - Streams every app result into `foss-ledger.sqlite` (WAL) + immutable `snapshots/YYYY-MM-DD/` + `latest/`
 * - Computes Day T vs Day T-1 Diff (`NEW_DISCLOSURE`, `NEW_DEPENDENCY_COMMIT`, `RESOLVED`, `ESCALATED`, `BUILD_REGRESSED`)
 * - Optionally prunes temporary workspaces immediately (`pruneWorkspaces: true`) for 500+ repo scale.
 */
export async function runDailyCyberOrgScan({
  catalogPath,
  apps = null,
  taskId = 'foss-remediation',
  skillDirs = [],
  dataDir = null,
  dbPath = null,
  workRoot = null,
  repoMap = {},
  iqBaseUrl = process.env.SONATYPE_IQ_URL || null,
  orgAgentMdPath = null,
  iqEvalMap = {},
  iqScanExecutor = null,
  iqFetchImpl = undefined,
  maxIqConcurrency = 4,
  advisoryMap = {},
  allowLiveAdvisory = false,
  advisoryFetchImpl = undefined,
  nexusUrl = null,
  nexusUrls = null,
  nexusVersionMap = {},
  nexusFetchImpl = undefined,
  confluenceMap = {},
  verifyBuild = true,
  baselineProbe = null,
  postBuildProbe = null,
  applyQuickWins = true,
  skipBuildExec = true,
  useWorktree = false,
  mirrorDir = process.env.FOSS_GIT_MIRROR_DIR || null,
  diskCacheDir = process.env.FOSS_DISK_CACHE_DIR || null,
  pruneWorkspaces = false,
  concurrency = 'auto',
  baseBranch = 'main',
  snapshotDate = new Date().toISOString().slice(0, 10),
  runId = null,
  shard = null,
  offline = false,
  showProgress = false,
  heartbeatIntervalMs = 5000,
  onProgress = null,
  progressStream = process.stderr,
  systemProbe = null
}) {
  const driver = getCyberTask(taskId);
  if (!driver) {
    throw new Error(`Unknown cyber task '${taskId}'. Registered tasks: ${listCyberTasks().map((t) => t.id).join(', ')}`);
  }

  const equippedSkills = discoverMarkdownSkills(skillDirs);
  const ledgerPaths = resolveLedgerPaths({ dataDir, dbPath });
  const resolvedDataDir = ledgerPaths.dataDir;
  const resolvedDbPath = ledgerPaths.dbPath;
  const resolvedWorkRoot = path.resolve(workRoot || path.join(resolvedDataDir, 'workspaces'));
  const resolvedPlaybookDir = path.join(resolvedDataDir, 'playbooks');
  const resolvedRunId = runId || `daily-${snapshotDate}-${Date.now().toString(36)}`;
  const startedAtIso = new Date().toISOString();

  let catalogApps = [];
  const warnings = [];
  if (Array.isArray(apps) && apps.length > 0) {
    catalogApps = apps.map((a, idx) => ({
      rowNumber: idx + 1,
      repoUrl: a.repoUrl || a.git_repo_url,
      applicationId: a.applicationId || a.application_id || a.appName,
      appName: a.appName || a.applicationId || a.application_id,
      branch: a.branch || baseBranch || 'main',
      subpath: a.subpath || null,
      orgUnit: a.orgUnit || a.org_unit || null,
      ownerTeam: a.ownerTeam || a.owner_team || null
    }));
  } else if (catalogPath) {
    const parsed = parseOrgRepoCatalogFile(catalogPath);
    catalogApps = parsed.apps;
    warnings.push(...parsed.warnings);
  } else {
    throw new Error('Either catalogPath or apps array is required');
  }

  // Optional horizontal sharding (`--shard 1/4`)
  const shardSpec = parseShardSpec(shard);
  if (shardSpec) {
    catalogApps = catalogApps.filter(
      (a) => stableShardBucket(a.applicationId, shardSpec.total) === shardSpec.index
    );
  }

  // Build DAG plan keyed uniquely by applicationId (using synthetic repoUrl key `appId::repoUrl` when monorepo shares repoUrl)
  const planEntries = catalogApps.map((a) => ({
    repoUrl: a.applicationId,
    actualRepoUrl: a.repoUrl,
    appName: a.applicationId,
    repoDir: (() => {
      const baseLocal = repoMap[a.applicationId] || repoMap[a.repoUrl] || (fs.existsSync(a.repoUrl) ? a.repoUrl : null);
      return baseLocal && a.subpath ? path.join(baseLocal, a.subpath) : baseLocal;
    })(),
    rows: [],
    appEntry: a
  }));

  const executionPlan = buildPortfolioExecutionPlan(planEntries, {
    repoMap: {},
    maxConcurrency: concurrency,
    verifyBuild,
    systemProbe
  });
  const entryById = new Map(planEntries.map((e) => [e.repoUrl, e]));
  const hasAnyJvm = executionPlan.waves.some((w) =>
    w.repos.some((r) => r.ecosystem === 'java-maven' || r.ecosystem === 'java-gradle')
  );

  const runLogDir = path.join(resolvedDataDir, 'runs', resolvedRunId);
  const progress = createPortfolioProgressTracker({
    runId: resolvedRunId,
    totalApps: catalogApps.length,
    outDir: runLogDir,
    enabled: Boolean(showProgress),
    stream: progressStream,
    heartbeatIntervalMs,
    onProgress
  });

  const controller = new AdaptiveConcurrencyController({
    maxConcurrency: concurrency,
    verifyBuild,
    hasJvmRepos: hasAnyJvm,
    systemProbe,
    onEvent: (ev) => progress.concurrencyAdjusted(ev)
  });

  progress.start({
    totalCves: 0,
    baseBranch,
    verifyBuild,
    schedulingStrategy: executionPlan.strategy,
    totalWaves: executionPlan.totalWaves,
    dependencyEdges: executionPlan.totalDependencyEdges,
    headroom: executionPlan.headroom,
    maxConcurrency: controller.maxConcurrency
  });

  const iqCoordinator = createIqDiscoveryCoordinator({ maxIqConcurrency });
  const sharedAdvisoryCache = new Map();
  const sharedNexusCache = new Map();
  const ledger = openCyberLedger(resolvedDataDir, { dbPath: resolvedDbPath });

  let dagExec;
  try {
    dagExec = await executeDagWithAdaptiveConcurrency({
      executionPlan,
      itemsByRepoUrl: entryById,
      controller,
      verifyBuild,
      progress,
      workerFn: async ({ job, planNode, waveIndex, upstreamOutcomes }) => {
        const appEntry = job.appEntry;
        const jobStart = Date.now();
        progress.appStart({
          appName: appEntry.applicationId,
          ecosystem: planNode?.ecosystem || 'unknown',
          waveIndex,
          baseBranch: appEntry.branch || baseBranch,
          cveCount: 0
        });

        let acquired = null;
        let res;
        try {
          const perAppRepoMap = {
            ...repoMap,
            ...(repoMap[appEntry.applicationId] ? { [appEntry.repoUrl]: repoMap[appEntry.applicationId] } : {})
          };
          acquired = await acquireRepoAsync(appEntry.repoUrl, {
            workRoot: path.join(resolvedWorkRoot, slugifyRepoUrl(appEntry.applicationId)),
            repoMap: perAppRepoMap,
            runId: resolvedRunId,
            baseBranch: appEntry.branch || baseBranch || 'main',
            useWorktree,
            mirrorDir
          });

          const targetDir = appEntry.subpath ? path.join(acquired.repoDir, appEntry.subpath) : acquired.repoDir;
          const commitSha = await resolveCommitShaAsync(acquired.repoDir);

          res = await driver.executeApp({
            appEntry,
            repoDir: acquired.repoDir,
            workDir: targetDir,
            branch: acquired.branch,
            commitSha,
            iqCoordinator,
            progress,
            options: {
              iqBaseUrl,
              orgAgentMdPath,
              iqEvalMap,
              iqScanExecutor,
              iqFetchImpl,
              advisoryMap,
              allowLiveAdvisory,
              advisoryFetchImpl,
              nexusUrl,
              nexusUrls,
              nexusVersionMap,
              nexusFetchImpl,
              confluenceMap,
              sharedAdvisoryCache,
              sharedNexusCache,
              verifyBuild,
              baselineProbe,
              postBuildProbe,
              applyQuickWins,
              skipBuildExec,
              upstreamOutcomes,
              waveIndex,
              snapshotDate,
              offline,
              diskCacheDir,
              playbookDir: resolvedPlaybookDir
            }
          });
        } catch (err) {
          res = {
            applicationId: appEntry.applicationId,
            appName: appEntry.appName || appEntry.applicationId,
            gitRepoUrl: appEntry.repoUrl,
            subpath: appEntry.subpath || null,
            orgUnit: appEntry.orgUnit || null,
            ownerTeam: appEntry.ownerTeam || null,
            status: 'FAILED',
            buildStatus: 'BUILD_FAILED',
            buildVerified: false,
            error: err.message,
            durationMs: Date.now() - jobStart,
            findings: [],
            cves: []
          };
        } finally {
          if (pruneWorkspaces && acquired?.repoDir) {
            await cleanupWorkspaceAsync(acquired.repoDir, { mirrorPath: acquired.mirrorPath || null });
          }
        }

        // Stream directly into SQLite WAL ledger (idempotent UPSERT!)
        ledger.upsertAppResult({
          runId: resolvedRunId,
          snapshotDate,
          taskType: driver.id,
          app: res
        });

        const findings = res.findings || res.cves || [];
        progress.appDone({
          appName: appEntry.applicationId,
          status: res.status || 'COMPLETED',
          clearedCount: findings.filter((f) => f.cleared).length,
          totalCves: findings.length,
          buildStatus: res.buildStatus,
          buildVerified: Boolean(res.buildVerified),
          durationMs: res.durationMs ?? Date.now() - jobStart,
          error: res.error || null
        });

        return res;
      }
    });

    const finalized = ledger.finalizeDailySnapshot({
      runId: resolvedRunId,
      snapshotDate,
      taskType: driver.id,
      startedAt: startedAtIso,
      schedulerMode: dagExec.schedulingMode
    });

    progress.finish({
      clearedTotal: finalized.snapshotDoc.summary.clearedFindings,
      totalCves: finalized.snapshotDoc.summary.totalFindings,
      executiveSummaryPath: finalized.paths.dailyDiffMdPath
    });

    return {
      runId: resolvedRunId,
      snapshotDate,
      prevSnapshotDate: finalized.prevSnapshotDate,
      taskId: driver.id,
      equippedSkills: equippedSkills.map((s) => ({
        name: s.name,
        cyberTask: s.cyberTask,
        pureMarkdown: s.pureMarkdown
      })),
      warnings,
      iqConcurrencyStats: iqCoordinator.getStats(),
      runLogPath: progress.logPath,
      summary: finalized.snapshotDoc.summary,
      diffSummary: finalized.diffReport.summary,
      paths: finalized.paths,
      apps: dagExec.results
    };
  } finally {
    progress.stop();
    ledger.close();
  }
}
