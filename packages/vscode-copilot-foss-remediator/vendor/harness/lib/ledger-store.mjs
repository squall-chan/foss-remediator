import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { atomicWriteFileSync } from './perf-cache.mjs';
import { computeDailyDiff, renderDailyDiffMarkdown } from './daily-diff.mjs';

const SEVERITY_RANK = { UNKNOWN: 0, LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };

function safeSlug(id) {
  return String(id || 'app').replace(/[^a-zA-Z0-9._-]+/g, '_').slice(0, 100);
}

function diffDays(dateA, dateB) {
  if (!dateA || !dateB) return 0;
  const a = Date.parse(`${String(dateA).slice(0, 10)}T00:00:00Z`);
  const b = Date.parse(`${String(dateB).slice(0, 10)}T00:00:00Z`);
  if (Number.isNaN(a) || Number.isNaN(b)) return 0;
  return Math.max(0, Math.round((b - a) / 86400000));
}

function sha256Text(text) {
  return crypto.createHash('sha256').update(String(text || ''), 'utf8').digest('hex');
}

function initSchema(db) {
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA synchronous = NORMAL;
    PRAGMA busy_timeout = 5000;

    CREATE TABLE IF NOT EXISTS runs (
      run_id TEXT PRIMARY KEY,
      snapshot_date TEXT NOT NULL,
      task_type TEXT NOT NULL DEFAULT 'foss-remediation',
      started_at TEXT NOT NULL,
      finished_at TEXT,
      status TEXT NOT NULL DEFAULT 'COMPLETED',
      total_apps INTEGER NOT NULL DEFAULT 0,
      build_verified_apps INTEGER NOT NULL DEFAULT 0,
      scheduler_mode TEXT DEFAULT 'EVENT_DRIVEN_DAG'
    );

    CREATE TABLE IF NOT EXISTS applications (
      application_id TEXT PRIMARY KEY,
      app_name TEXT NOT NULL,
      git_repo_url TEXT NOT NULL,
      subpath TEXT,
      default_branch TEXT DEFAULT 'main',
      ecosystem TEXT DEFAULT 'unknown',
      org_unit TEXT,
      owner_team TEXT,
      iq_server_url TEXT,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS app_snapshots (
      snapshot_date TEXT NOT NULL,
      task_type TEXT NOT NULL DEFAULT 'foss-remediation',
      application_id TEXT NOT NULL,
      run_id TEXT NOT NULL,
      commit_sha TEXT,
      discovery_source TEXT,
      iq_report_id TEXT,
      iq_report_url TEXT,
      build_status TEXT,
      build_verified INTEGER NOT NULL DEFAULT 0,
      build_exit_code INTEGER,
      build_log_path TEXT,
      review_report_path TEXT,
      total_findings INTEGER NOT NULL DEFAULT 0,
      cleared_findings INTEGER NOT NULL DEFAULT 0,
      open_critical INTEGER NOT NULL DEFAULT 0,
      open_high INTEGER NOT NULL DEFAULT 0,
      open_medium INTEGER NOT NULL DEFAULT 0,
      open_low INTEGER NOT NULL DEFAULT 0,
      duration_ms INTEGER NOT NULL DEFAULT 0,
      PRIMARY KEY (snapshot_date, task_type, application_id)
    );

    CREATE TABLE IF NOT EXISTS findings (
      snapshot_date TEXT NOT NULL,
      task_type TEXT NOT NULL DEFAULT 'foss-remediation',
      application_id TEXT NOT NULL,
      finding_id TEXT NOT NULL,
      resource_key TEXT NOT NULL,
      package_key TEXT,
      installed_version TEXT,
      target_version TEXT,
      severity TEXT NOT NULL DEFAULT 'UNKNOWN',
      cvss REAL,
      kev INTEGER NOT NULL DEFAULT 0,
      epss REAL,
      reachability TEXT,
      track TEXT,
      status TEXT,
      cleared INTEGER NOT NULL DEFAULT 0,
      pr_ready INTEGER NOT NULL DEFAULT 0,
      first_seen_date TEXT NOT NULL,
      age_days INTEGER NOT NULL DEFAULT 0,
      iq_policy_action TEXT,
      evidence_path TEXT,
      PRIMARY KEY (snapshot_date, task_type, application_id, finding_id, resource_key)
    );

    CREATE TABLE IF NOT EXISTS daily_diffs (
      snapshot_date TEXT NOT NULL,
      prev_snapshot_date TEXT,
      task_type TEXT NOT NULL DEFAULT 'foss-remediation',
      application_id TEXT NOT NULL,
      finding_id TEXT NOT NULL,
      resource_key TEXT NOT NULL,
      diff_type TEXT NOT NULL,
      cause_classification TEXT,
      prev_severity TEXT,
      curr_severity TEXT,
      prev_kev INTEGER NOT NULL DEFAULT 0,
      curr_kev INTEGER NOT NULL DEFAULT 0,
      PRIMARY KEY (snapshot_date, task_type, application_id, finding_id, resource_key, diff_type)
    );

    CREATE INDEX IF NOT EXISTS idx_findings_app_date ON findings (application_id, snapshot_date);
    CREATE INDEX IF NOT EXISTS idx_findings_id_date ON findings (finding_id, snapshot_date);
    CREATE INDEX IF NOT EXISTS idx_app_snapshots_date ON app_snapshots (snapshot_date, task_type);
    CREATE INDEX IF NOT EXISTS idx_daily_diffs_date ON daily_diffs (snapshot_date, task_type);
  `);
}

/**
 * Resolves persistent ledger paths so sandboxed OpenCode / CI runners can mount an external
 * persistent folder for both the SQLite database file and immutable daily snapshots.
 *
 * Precedence for SQLite DB file:
 *   1. Explicit `dbPath` (`--db-path`)
 *   2. `CYBER_LEDGER_DB_PATH` or `FOSS_LEDGER_DB_PATH` env var
 *   3. `<dataDir>/foss-ledger.sqlite`
 *
 * Precedence for Snapshot Data Directory:
 *   1. Explicit `dataDir` (`--data-dir` / `--store`)
 *   2. `CYBER_DATA_DIR` or `FOSS_DATA_DIR` env var
 *   3. Parent directory of explicit `dbPath` (when provided)
 *   4. `.foss-remediator/cyber-ledger`
 */
export function resolveLedgerPaths({ dataDir = null, dbPath = null, env = process.env } = {}) {
  const rawDb = dbPath || env?.CYBER_LEDGER_DB_PATH || env?.FOSS_LEDGER_DB_PATH || null;
  const rawDir = dataDir || env?.CYBER_DATA_DIR || env?.FOSS_DATA_DIR || null;

  let resolvedDbPath = null;
  if (rawDb) {
    const absDb = path.resolve(String(rawDb));
    const looksLikeFile = /\.(sqlite|sqlite3|db)$/i.test(absDb) || (fs.existsSync(absDb) && fs.statSync(absDb).isFile());
    resolvedDbPath = looksLikeFile ? absDb : path.join(absDb, 'foss-ledger.sqlite');
  }

  const resolvedDataDir = rawDir
    ? path.resolve(String(rawDir))
    : resolvedDbPath
      ? path.dirname(resolvedDbPath)
      : path.resolve('.foss-remediator/cyber-ledger');

  if (!resolvedDbPath) {
    resolvedDbPath = path.join(resolvedDataDir, 'foss-ledger.sqlite');
  }

  return {
    dataDir: resolvedDataDir,
    dbPath: resolvedDbPath
  };
}

/**
 * Structured, queryable SQLite WAL Cyber Ledger + Immutable Daily Snapshot Manager.
 * - Zero external dependencies (uses Node 22+ built-in `node:sqlite` in WAL mode for concurrent readers).
 * - Supports configurable SQLite file location (`dbPath` / `FOSS_LEDGER_DB_PATH` / `CYBER_LEDGER_DB_PATH`)
 *   for sandboxed environments with externally mounted persistent volumes.
 * - Supports idempotent daily UPSERT per `(snapshot_date, task_type, application_id)`.
 * - Works identically for FOSS CVE remediation AND any other equipped cyber skill (`secret-hygiene`, `sast`, etc.).
 * - Writes immutable `snapshots/YYYY-MM-DD/` (`snapshot.json`, `findings.ndjson`, `daily-diff.json`,
 *   `DAILY_DIFF_SUMMARY.md`, `manifest.sha256`) and atomically updates `latest/` for external apps/agents.
 */
export function openCyberLedger(dataDir = null, { readonly = false, dbPath = null, env = process.env } = {}) {
  const resolved = resolveLedgerPaths({ dataDir, dbPath, env });
  const absDir = resolved.dataDir;
  const finalDbPath = resolved.dbPath;
  if (!readonly) {
    fs.mkdirSync(absDir, { recursive: true });
    fs.mkdirSync(path.dirname(finalDbPath), { recursive: true });
  }
  const db = new DatabaseSync(finalDbPath, readonly ? { readOnly: true } : {});
  if (!readonly) {
    initSchema(db);
  } else {
    try {
      db.exec('PRAGMA busy_timeout = 5000;');
    } catch {
      // ignore on read-only
    }
  }

  const getAppSnapshotWithFindings = (snapshotDate, taskType) => {
    const appRows = db
      .prepare(
        `SELECT s.*, a.app_name, a.git_repo_url, a.subpath, a.default_branch, a.ecosystem, a.org_unit, a.owner_team, a.iq_server_url
         FROM app_snapshots s
         LEFT JOIN applications a ON a.application_id = s.application_id
         WHERE s.snapshot_date = ? AND s.task_type = ?
         ORDER BY s.application_id`
      )
      .all(snapshotDate, taskType);

    const findingStmt = db.prepare(
      `SELECT * FROM findings WHERE snapshot_date = ? AND task_type = ? AND application_id = ? ORDER BY finding_id, resource_key`
    );

    return appRows.map((row) => {
      const fRows = findingStmt.all(snapshotDate, taskType, row.application_id);
      return {
        applicationId: row.application_id,
        appName: row.app_name || row.application_id,
        gitRepoUrl: row.git_repo_url,
        subpath: row.subpath || null,
        defaultBranch: row.default_branch || 'main',
        ecosystem: row.ecosystem || 'unknown',
        orgUnit: row.org_unit || null,
        ownerTeam: row.owner_team || null,
        iqServerUrl: row.iq_server_url || null,
        snapshotDate: row.snapshot_date,
        taskType: row.task_type,
        runId: row.run_id,
        commitSha: row.commit_sha || null,
        discoverySource: row.discovery_source || null,
        iqReportId: row.iq_report_id || null,
        iqReportUrl: row.iq_report_url || null,
        buildStatus: row.build_status,
        buildVerified: Boolean(row.build_verified),
        buildExitCode: row.build_exit_code,
        buildLogPath: row.build_log_path || null,
        reviewReportPath: row.review_report_path || null,
        totalFindings: row.total_findings,
        clearedFindings: row.cleared_findings,
        openByCriticality: {
          CRITICAL: row.open_critical,
          HIGH: row.open_high,
          MEDIUM: row.open_medium,
          LOW: row.open_low
        },
        durationMs: row.duration_ms,
        findings: fRows.map((f) => ({
          findingId: f.finding_id,
          cveId: f.finding_id,
          resourceKey: f.resource_key,
          packageUrl: f.resource_key,
          packageKey: f.package_key,
          installedVersion: f.installed_version,
          targetVersion: f.target_version,
          severity: f.severity,
          cvss: f.cvss,
          kev: Boolean(f.kev),
          epss: f.epss,
          reachability: f.reachability,
          track: f.track,
          status: f.status,
          cleared: Boolean(f.cleared),
          prReady: Boolean(f.pr_ready),
          firstSeenDate: f.first_seen_date,
          ageDays: f.age_days,
          iqPolicyAction: f.iq_policy_action,
          evidencePath: f.evidence_path
        }))
      };
    });
  };

  return {
    dataDir: absDir,
    dbPath: finalDbPath,
    db,

    close() {
      try {
        db.close();
      } catch {
        // ignore double-close
      }
    },

    /**
     * Idempotently persists a single application's daily scan result into SQLite WAL.
     * Safe for repeated same-day runs/retries (UPSERTs cleanly without duplicating rows).
     */
    upsertAppResult({
      runId,
      snapshotDate,
      taskType = 'foss-remediation',
      app
    }) {
      const nowIso = new Date().toISOString();
      const appId = String(app.applicationId || app.appName || app.repoUrl);
      const findings = app.findings || app.cves || [];

      db.prepare(
        `INSERT INTO applications (application_id, app_name, git_repo_url, subpath, default_branch, ecosystem, org_unit, owner_team, iq_server_url, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(application_id) DO UPDATE SET
           app_name = excluded.app_name,
           git_repo_url = excluded.git_repo_url,
           subpath = excluded.subpath,
           default_branch = excluded.default_branch,
           ecosystem = excluded.ecosystem,
           org_unit = COALESCE(excluded.org_unit, applications.org_unit),
           owner_team = COALESCE(excluded.owner_team, applications.owner_team),
           iq_server_url = COALESCE(excluded.iq_server_url, applications.iq_server_url),
           updated_at = excluded.updated_at`
      ).run(
        appId,
        app.appName || appId,
        app.gitRepoUrl || app.repoUrl || '',
        app.subpath || null,
        app.defaultBranch || app.branch || 'main',
        app.ecosystem || 'unknown',
        app.orgUnit || null,
        app.ownerTeam || null,
        app.iqServerUrl || null,
        nowIso
      );

      let openC = 0;
      let openH = 0;
      let openM = 0;
      let openL = 0;
      let clearedCount = 0;
      for (const f of findings) {
        if (f.cleared) {
          clearedCount++;
          continue;
        }
        const s = String(f.severity || 'UNKNOWN').toUpperCase();
        if (s === 'CRITICAL') openC++;
        else if (s === 'HIGH') openH++;
        else if (s === 'MEDIUM') openM++;
        else if (s === 'LOW') openL++;
      }

      db.prepare(
        `INSERT INTO app_snapshots (
           snapshot_date, task_type, application_id, run_id, commit_sha, discovery_source,
           iq_report_id, iq_report_url, build_status, build_verified, build_exit_code,
           build_log_path, review_report_path, total_findings, cleared_findings,
           open_critical, open_high, open_medium, open_low, duration_ms
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(snapshot_date, task_type, application_id) DO UPDATE SET
           run_id = excluded.run_id,
           commit_sha = excluded.commit_sha,
           discovery_source = excluded.discovery_source,
           iq_report_id = excluded.iq_report_id,
           iq_report_url = excluded.iq_report_url,
           build_status = excluded.build_status,
           build_verified = excluded.build_verified,
           build_exit_code = excluded.build_exit_code,
           build_log_path = excluded.build_log_path,
           review_report_path = excluded.review_report_path,
           total_findings = excluded.total_findings,
           cleared_findings = excluded.cleared_findings,
           open_critical = excluded.open_critical,
           open_high = excluded.open_high,
           open_medium = excluded.open_medium,
           open_low = excluded.open_low,
           duration_ms = excluded.duration_ms`
      ).run(
        snapshotDate,
        taskType,
        appId,
        runId,
        app.commitSha || null,
        app.discoverySource || 'SONATYPE_IQ_BUILD',
        app.iqReportId || null,
        app.iqReportUrl || null,
        app.buildStatus || 'BUILD_NOT_EXECUTED_UNVERIFIED',
        app.buildVerified ? 1 : 0,
        app.buildEvidence?.exitCode ?? null,
        app.buildEvidence?.logPath || null,
        app.reviewReportPath || null,
        findings.length,
        clearedCount,
        openC,
        openH,
        openM,
        openL,
        app.durationMs || 0
      );

      // Replace today's findings for this (snapshot_date, task_type, application_id) idempotently,
      // carrying forward earliest `first_seen_date` from prior snapshots!
      const priorFirstSeenStmt = db.prepare(
        `SELECT MIN(first_seen_date) AS first_seen FROM findings
         WHERE task_type = ? AND application_id = ? AND finding_id = ? AND resource_key = ? AND snapshot_date < ?`
      );
      db.prepare(`DELETE FROM findings WHERE snapshot_date = ? AND task_type = ? AND application_id = ?`).run(
        snapshotDate,
        taskType,
        appId
      );

      const insertFindingStmt = db.prepare(
        `INSERT INTO findings (
           snapshot_date, task_type, application_id, finding_id, resource_key,
           package_key, installed_version, target_version, severity, cvss, kev, epss,
           reachability, track, status, cleared, pr_ready, first_seen_date, age_days,
           iq_policy_action, evidence_path
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      );

      for (const f of findings) {
        const findingId = String(f.findingId || f.cveId || 'UNKNOWN').toUpperCase();
        const resourceKey = String(f.packageUrl || f.resourceKey || f.packageKey || 'unknown');
        const prior = priorFirstSeenStmt.get(taskType, appId, findingId, resourceKey, snapshotDate);
        const firstSeenDate = prior?.first_seen || snapshotDate;
        const ageDays = diffDays(firstSeenDate, snapshotDate);
        insertFindingStmt.run(
          snapshotDate,
          taskType,
          appId,
          findingId,
          resourceKey,
          f.packageKey || resourceKey,
          f.installedVersion || null,
          f.targetVersion || null,
          String(f.severity || 'UNKNOWN').toUpperCase(),
          f.cvss ?? null,
          f.kev ? 1 : 0,
          f.epss ?? null,
          f.reachability || null,
          f.track || null,
          f.status || null,
          f.cleared ? 1 : 0,
          f.prReady ? 1 : 0,
          firstSeenDate,
          ageDays,
          f.iqPolicyAction || null,
          f.evidencePath || f.deepDivePath || null
        );
      }
    },

    /**
     * Finalizes the daily run, computes Day T vs Day T-1 diff, persists `daily_diffs`,
     * writes immutable `snapshots/YYYY-MM-DD/` artifacts (`snapshot.json`, `findings.ndjson`,
     * `daily-diff.json`, `DAILY_DIFF_SUMMARY.md`, `manifest.sha256`), and atomically updates `latest/`.
     */
    finalizeDailySnapshot({
      runId,
      snapshotDate,
      taskType = 'foss-remediation',
      startedAt = new Date().toISOString(),
      schedulerMode = 'EVENT_DRIVEN_DAG'
    }) {
      const currentApps = getAppSnapshotWithFindings(snapshotDate, taskType);
      const prevRow = db
        .prepare(`SELECT MAX(snapshot_date) AS prev_date FROM app_snapshots WHERE task_type = ? AND snapshot_date < ?`)
        .get(taskType, snapshotDate);
      const prevSnapshotDate = prevRow?.prev_date || null;
      const previousApps = prevSnapshotDate ? getAppSnapshotWithFindings(prevSnapshotDate, taskType) : [];

      const diffReport = computeDailyDiff({
        snapshotDate,
        prevSnapshotDate,
        taskType,
        currentApps,
        previousApps
      });

      // Persist run metadata & daily_diffs idempotently
      const buildVerifiedApps = currentApps.filter((a) => a.buildVerified).length;
      db.prepare(
        `INSERT INTO runs (run_id, snapshot_date, task_type, started_at, finished_at, status, total_apps, build_verified_apps, scheduler_mode)
         VALUES (?, ?, ?, ?, ?, 'COMPLETED', ?, ?, ?)
         ON CONFLICT(run_id) DO UPDATE SET
           finished_at = excluded.finished_at,
           total_apps = excluded.total_apps,
           build_verified_apps = excluded.build_verified_apps`
      ).run(runId, snapshotDate, taskType, startedAt, new Date().toISOString(), currentApps.length, buildVerifiedApps, schedulerMode);

      db.prepare(`DELETE FROM daily_diffs WHERE snapshot_date = ? AND task_type = ?`).run(snapshotDate, taskType);
      const insertDiffStmt = db.prepare(
        `INSERT OR REPLACE INTO daily_diffs (
           snapshot_date, prev_snapshot_date, task_type, application_id, finding_id, resource_key,
           diff_type, cause_classification, prev_severity, curr_severity, prev_kev, curr_kev
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      );
      for (const d of diffReport.diffs) {
        insertDiffStmt.run(
          snapshotDate,
          prevSnapshotDate,
          taskType,
          d.applicationId,
          d.findingId,
          d.packageUrl || d.packageKey || '',
          d.diffType,
          d.causeClassification || null,
          d.prevSeverity || null,
          d.currSeverity || null,
          d.prevKev ? 1 : 0,
          d.currKev ? 1 : 0
        );
      }

      // Build immutable daily snapshot document grouped by application_id
      const snapshotDoc = {
        schemaVersion: '2.0.0',
        snapshotDate,
        prevSnapshotDate,
        runId,
        taskType,
        generatedAt: new Date().toISOString(),
        summary: {
          totalApps: currentApps.length,
          buildVerifiedApps,
          totalFindings: currentApps.reduce((acc, a) => acc + a.totalFindings, 0),
          clearedFindings: currentApps.reduce((acc, a) => acc + a.clearedFindings, 0),
          openFindings: currentApps.reduce((acc, a) => acc + (a.totalFindings - a.clearedFindings), 0),
          openByCriticality: {
            CRITICAL: currentApps.reduce((acc, a) => acc + a.openByCriticality.CRITICAL, 0),
            HIGH: currentApps.reduce((acc, a) => acc + a.openByCriticality.HIGH, 0),
            MEDIUM: currentApps.reduce((acc, a) => acc + a.openByCriticality.MEDIUM, 0),
            LOW: currentApps.reduce((acc, a) => acc + a.openByCriticality.LOW, 0)
          },
          dailyDelta: diffReport.summary
        },
        applications: currentApps
      };

      const snapDir = path.join(absDir, 'snapshots', snapshotDate);
      const latestDir = path.join(absDir, 'latest');
      const latestAppsDir = path.join(latestDir, 'apps');
      fs.mkdirSync(snapDir, { recursive: true });
      fs.mkdirSync(latestAppsDir, { recursive: true });

      const snapJsonText = JSON.stringify(snapshotDoc, null, 2) + '\n';
      const diffJsonText = JSON.stringify(diffReport, null, 2) + '\n';
      const diffMdText = renderDailyDiffMarkdown(diffReport);
      const ndjsonLines = [];
      for (const app of currentApps) {
        for (const f of app.findings) {
          ndjsonLines.push(
            JSON.stringify({
              snapshotDate,
              taskType,
              applicationId: app.applicationId,
              appName: app.appName,
              orgUnit: app.orgUnit,
              ecosystem: app.ecosystem,
              commitSha: app.commitSha,
              buildVerified: app.buildVerified,
              ...f
            })
          );
        }
      }
      const ndjsonText = ndjsonLines.join('\n') + (ndjsonLines.length > 0 ? '\n' : '');

      const snapshotJsonPath = path.join(snapDir, 'snapshot.json');
      const findingsNdjsonPath = path.join(snapDir, 'findings.ndjson');
      const dailyDiffJsonPath = path.join(snapDir, 'daily-diff.json');
      const dailyDiffMdPath = path.join(snapDir, 'DAILY_DIFF_SUMMARY.md');
      const manifestPath = path.join(snapDir, 'manifest.sha256');

      atomicWriteFileSync(snapshotJsonPath, snapJsonText);
      atomicWriteFileSync(findingsNdjsonPath, ndjsonText);
      atomicWriteFileSync(dailyDiffJsonPath, diffJsonText);
      atomicWriteFileSync(dailyDiffMdPath, diffMdText);

      const checksumManifest = [
        `${sha256Text(snapJsonText)}  snapshot.json`,
        `${sha256Text(ndjsonText)}  findings.ndjson`,
        `${sha256Text(diffJsonText)}  daily-diff.json`,
        `${sha256Text(diffMdText)}  DAILY_DIFF_SUMMARY.md`
      ].join('\n') + '\n';
      atomicWriteFileSync(manifestPath, checksumManifest);

      // Atomic latest/ promotion for external apps & agents
      const latestSnapshotPath = path.join(latestDir, 'snapshot.json');
      const latestDiffPath = path.join(latestDir, 'daily-diff.json');
      const latestDiffMdPath = path.join(latestDir, 'DAILY_DIFF_SUMMARY.md');
      atomicWriteFileSync(latestSnapshotPath, snapJsonText);
      atomicWriteFileSync(latestDiffPath, diffJsonText);
      atomicWriteFileSync(latestDiffMdPath, diffMdText);
      for (const app of currentApps) {
        atomicWriteFileSync(
          path.join(latestAppsDir, `${safeSlug(app.applicationId)}.json`),
          JSON.stringify(app, null, 2) + '\n'
        );
      }

      return {
        snapshotDate,
        prevSnapshotDate,
        snapshotDoc,
        diffReport,
        paths: {
          dbPath: finalDbPath,
          snapDir,
          snapshotJsonPath,
          findingsNdjsonPath,
          dailyDiffJsonPath,
          dailyDiffMdPath,
          manifestPath,
          latestSnapshotPath,
          latestDiffPath,
          latestAppsDir
        }
      };
    },

    /**
     * Read-only query: latest vulnerabilities grouped by application_id.
     */
    queryLatestByApp({ taskType = 'foss-remediation', applicationId = null, orgUnit = null, minSeverity = null, onlyOpen = false } = {}) {
      const latestRow = db
        .prepare(`SELECT MAX(snapshot_date) AS latest_date FROM app_snapshots WHERE task_type = ?`)
        .get(taskType);
      const latestDate = latestRow?.latest_date || null;
      if (!latestDate) return { snapshotDate: null, taskType, applications: [] };

      let apps = getAppSnapshotWithFindings(latestDate, taskType);
      if (applicationId) {
        apps = apps.filter((a) => a.applicationId.toLowerCase() === String(applicationId).toLowerCase());
      }
      if (orgUnit) {
        apps = apps.filter((a) => String(a.orgUnit || '').toLowerCase() === String(orgUnit).toLowerCase());
      }
      const minRank = minSeverity ? SEVERITY_RANK[String(minSeverity).toUpperCase()] ?? 0 : 0;
      if (onlyOpen || minRank > 0) {
        apps = apps.map((a) => ({
          ...a,
          findings: a.findings.filter(
            (f) => (!onlyOpen || !f.cleared) && (SEVERITY_RANK[f.severity] ?? 0) >= minRank
          )
        }));
      }
      return { snapshotDate: latestDate, taskType, totalApps: apps.length, applications: apps };
    },

    /**
     * Read-only query: daily diff between snapshotDate and its predecessor (or two explicit dates).
     */
    queryDailyDiff({ snapshotDate = null, compareDate = null, taskType = 'foss-remediation', applicationId = null, diffType = null } = {}) {
      const targetDate =
        snapshotDate ||
        db.prepare(`SELECT MAX(snapshot_date) AS d FROM app_snapshots WHERE task_type = ?`).get(taskType)?.d ||
        null;
      if (!targetDate) return { snapshotDate: null, diffs: [] };

      if (compareDate) {
        const curr = getAppSnapshotWithFindings(targetDate, taskType);
        const prev = getAppSnapshotWithFindings(compareDate, taskType);
        const computed = computeDailyDiff({ snapshotDate: targetDate, prevSnapshotDate: compareDate, taskType, currentApps: curr, previousApps: prev });
        if (applicationId) {
          computed.diffs = computed.diffs.filter((d) => d.applicationId.toLowerCase() === String(applicationId).toLowerCase());
        }
        if (diffType) {
          computed.diffs = computed.diffs.filter((d) => d.diffType === diffType);
        }
        return computed;
      }

      let sql = `SELECT * FROM daily_diffs WHERE snapshot_date = ? AND task_type = ?`;
      const params = [targetDate, taskType];
      if (applicationId) {
        sql += ` AND LOWER(application_id) = LOWER(?)`;
        params.push(applicationId);
      }
      if (diffType) {
        sql += ` AND diff_type = ?`;
        params.push(diffType);
      }
      const rows = db.prepare(sql).all(...params);
      return {
        snapshotDate: targetDate,
        prevSnapshotDate: rows[0]?.prev_snapshot_date || null,
        taskType,
        count: rows.length,
        diffs: rows.map((r) => ({
          snapshotDate: r.snapshot_date,
          prevSnapshotDate: r.prev_snapshot_date,
          applicationId: r.application_id,
          findingId: r.finding_id,
          resourceKey: r.resource_key,
          diffType: r.diff_type,
          causeClassification: r.cause_classification,
          prevSeverity: r.prev_severity,
          currSeverity: r.curr_severity,
          prevKev: Boolean(r.prev_kev),
          currKev: Boolean(r.curr_kev)
        }))
      };
    },

    /**
     * Read-only query: multi-day burn-down trend for an org or specific application_id.
     */
    queryTrend({ taskType = 'foss-remediation', applicationId = null, orgUnit = null, days = 30 } = {}) {
      let sql = `
        SELECT
          s.snapshot_date,
          COUNT(*) AS total_apps,
          SUM(s.build_verified) AS build_verified_apps,
          SUM(s.total_findings) AS total_findings,
          SUM(s.cleared_findings) AS cleared_findings,
          SUM(s.total_findings - s.cleared_findings) AS open_findings,
          SUM(s.open_critical) AS open_critical,
          SUM(s.open_high) AS open_high,
          SUM(s.open_medium) AS open_medium,
          SUM(s.open_low) AS open_low
        FROM app_snapshots s
        LEFT JOIN applications a ON a.application_id = s.application_id
        WHERE s.task_type = ?
      `;
      const params = [taskType];
      if (applicationId) {
        sql += ` AND LOWER(s.application_id) = LOWER(?)`;
        params.push(applicationId);
      }
      if (orgUnit) {
        sql += ` AND LOWER(a.org_unit) = LOWER(?)`;
        params.push(orgUnit);
      }
      sql += ` GROUP BY s.snapshot_date ORDER BY s.snapshot_date DESC LIMIT ?`;
      params.push(Math.max(1, Number(days) || 30));

      const rows = db.prepare(sql).all(...params).reverse();
      return {
        taskType,
        applicationId: applicationId || null,
        orgUnit: orgUnit || null,
        points: rows.map((r) => ({
          snapshotDate: r.snapshot_date,
          totalApps: r.total_apps,
          buildVerifiedApps: r.build_verified_apps,
          totalFindings: r.total_findings,
          clearedFindings: r.cleared_findings,
          openFindings: r.open_findings,
          openByCriticality: {
            CRITICAL: r.open_critical,
            HIGH: r.open_high,
            MEDIUM: r.open_medium,
            LOW: r.open_low
          }
        }))
      };
    },

    /**
     * Read-only query: instant cross-org blast search for a CVE or finding ID ("Which apps have CVE-X today?").
     */
    searchFindingAcrossOrg({ findingId, snapshotDate = null, taskType = 'foss-remediation', onlyOpen = true } = {}) {
      const targetDate =
        snapshotDate ||
        db.prepare(`SELECT MAX(snapshot_date) AS d FROM app_snapshots WHERE task_type = ?`).get(taskType)?.d ||
        null;
      if (!targetDate || !findingId) return { snapshotDate: targetDate, findingId, matches: [] };
      const rows = db
        .prepare(
          `SELECT f.*, a.app_name, a.git_repo_url, a.org_unit, a.owner_team, s.build_status, s.build_verified
           FROM findings f
           LEFT JOIN applications a ON a.application_id = f.application_id
           LEFT JOIN app_snapshots s ON s.snapshot_date = f.snapshot_date AND s.task_type = f.task_type AND s.application_id = f.application_id
           WHERE f.snapshot_date = ? AND f.task_type = ? AND UPPER(f.finding_id) = UPPER(?)
           ${onlyOpen ? 'AND f.cleared = 0' : ''}
           ORDER BY f.application_id`
        )
        .all(targetDate, taskType, String(findingId).trim());
      return {
        snapshotDate: targetDate,
        taskType,
        findingId: String(findingId).toUpperCase(),
        affectedAppCount: new Set(rows.map((r) => r.application_id)).size,
        matches: rows.map((r) => ({
          applicationId: r.application_id,
          appName: r.app_name || r.application_id,
          gitRepoUrl: r.git_repo_url,
          orgUnit: r.org_unit,
          ownerTeam: r.owner_team,
          packageKey: r.package_key,
          installedVersion: r.installed_version,
          targetVersion: r.target_version,
          severity: r.severity,
          kev: Boolean(r.kev),
          track: r.track,
          cleared: Boolean(r.cleared),
          firstSeenDate: r.first_seen_date,
          ageDays: r.age_days,
          buildVerified: Boolean(r.build_verified),
          evidencePath: r.evidence_path
        }))
      };
    }
  };
}
