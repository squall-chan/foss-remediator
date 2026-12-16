import { mdTableRow, normalizeMarkdown } from './markdown-lint.mjs';

const SEVERITY_RANK = { UNKNOWN: 0, LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };

function sevRank(s) {
  return SEVERITY_RANK[String(s || 'UNKNOWN').toUpperCase()] ?? 0;
}

function diffDays(dateA, dateB) {
  if (!dateA || !dateB) return 0;
  const a = Date.parse(`${String(dateA).slice(0, 10)}T00:00:00Z`);
  const b = Date.parse(`${String(dateB).slice(0, 10)}T00:00:00Z`);
  if (Number.isNaN(a) || Number.isNaN(b)) return 0;
  return Math.max(0, Math.round((b - a) / 86400000));
}

function findingIdentityKey(appId, f) {
  const id = String(f.findingId || f.cveId || '').toUpperCase();
  const res = String(f.packageUrl || f.resourceKey || f.packageKey || '').toLowerCase();
  return `${String(appId).toLowerCase()}::${id}::${res}`;
}

/**
 * Computes a finding-level daily diff between Day T (`currentApps`) and Day T-1 (`previousApps`).
 * Works identically across FOSS CVE remediation and any other equipped cyber task (e.g. secret-hygiene, SAST).
 */
export function computeDailyDiff({
  snapshotDate,
  prevSnapshotDate = null,
  taskType = 'foss-remediation',
  currentApps = [],
  previousApps = []
}) {
  const prevAppMap = new Map(previousApps.map((a) => [String(a.applicationId).toLowerCase(), a]));
  const currAppMap = new Map(currentApps.map((a) => [String(a.applicationId).toLowerCase(), a]));

  const prevOpen = new Map();
  for (const app of previousApps) {
    for (const f of app.findings || []) {
      if (f.cleared) continue;
      prevOpen.set(findingIdentityKey(app.applicationId, f), { app, f });
    }
  }

  const currOpen = new Map();
  const currAll = new Map();
  for (const app of currentApps) {
    for (const f of app.findings || []) {
      const k = findingIdentityKey(app.applicationId, f);
      currAll.set(k, { app, f });
      if (!f.cleared) {
        currOpen.set(k, { app, f });
      }
    }
  }

  const newFindings = [];
  const resolvedFindings = [];
  const persistentFindings = [];
  const escalatedFindings = [];
  const buildRegressions = [];
  const diffs = [];

  // 1. Inspect current open findings vs previous day
  for (const [k, { app, f }] of currOpen.entries()) {
    const prevEntry = prevOpen.get(k);
    const prevApp = prevAppMap.get(String(app.applicationId).toLowerCase()) || null;
    const findingId = f.findingId || f.cveId;
    const resourceKey = f.packageUrl || f.resourceKey || f.packageKey || '';

    if (!prevEntry) {
      let cause = 'NEW_FIRST_OBSERVATION';
      if (prevApp) {
        if (prevApp.commitSha && app.commitSha && prevApp.commitSha === app.commitSha) {
          cause = 'NEW_DISCLOSURE';
        } else {
          cause = 'NEW_DEPENDENCY_COMMIT';
        }
      }
      const item = {
        snapshotDate,
        prevSnapshotDate,
        applicationId: app.applicationId,
        appName: app.appName || app.applicationId,
        findingId,
        packageKey: f.packageKey || resourceKey,
        packageUrl: resourceKey,
        diffType: cause,
        causeClassification: cause,
        prevSeverity: null,
        currSeverity: f.severity || 'UNKNOWN',
        prevKev: false,
        currKev: Boolean(f.kev),
        track: f.track || null
      };
      newFindings.push(item);
      diffs.push(item);
    } else {
      const prevF = prevEntry.f;
      const firstSeenDate = prevF.firstSeenDate || prevSnapshotDate || snapshotDate;
      const ageDays = diffDays(firstSeenDate, snapshotDate);
      const sevUp = sevRank(f.severity) > sevRank(prevF.severity);
      const kevUp = !prevF.kev && Boolean(f.kev);

      if (sevUp || kevUp) {
        const esc = {
          snapshotDate,
          prevSnapshotDate,
          applicationId: app.applicationId,
          appName: app.appName || app.applicationId,
          findingId,
          packageKey: f.packageKey || resourceKey,
          packageUrl: resourceKey,
          diffType: 'SEVERITY_OR_KEV_ESCALATED',
          causeClassification: kevUp ? 'ADDED_TO_CISA_KEV' : 'SEVERITY_UPGRADED',
          prevSeverity: prevF.severity || 'UNKNOWN',
          currSeverity: f.severity || 'UNKNOWN',
          prevKev: Boolean(prevF.kev),
          currKev: Boolean(f.kev),
          firstSeenDate,
          ageDays
        };
        escalatedFindings.push(esc);
        diffs.push(esc);
      }

      persistentFindings.push({
        applicationId: app.applicationId,
        findingId,
        packageKey: f.packageKey || resourceKey,
        severity: f.severity || 'UNKNOWN',
        kev: Boolean(f.kev),
        firstSeenDate,
        ageDays
      });
    }
  }

  // 2. Inspect previously open findings that are now absent or cleared
  for (const [k, { app, f }] of prevOpen.entries()) {
    if (currOpen.has(k)) continue;
    const currApp = currAppMap.get(String(app.applicationId).toLowerCase());
    if (!currApp) continue; // App wasn't scanned today; avoid false RESOLVED
    const currHit = currAll.get(k);
    const findingId = f.findingId || f.cveId;
    const resourceKey = f.packageUrl || f.resourceKey || f.packageKey || '';
    const item = {
      snapshotDate,
      prevSnapshotDate,
      applicationId: app.applicationId,
      appName: app.appName || app.applicationId,
      findingId,
      packageKey: f.packageKey || resourceKey,
      packageUrl: resourceKey,
      diffType: 'RESOLVED',
      causeClassification: currHit?.f?.cleared ? `CLEARED_${currHit.f.track || 'REMEDIATED'}` : 'REMOVED_OR_FIXED_UPSTREAM',
      prevSeverity: f.severity || 'UNKNOWN',
      currSeverity: currHit?.f?.severity || f.severity || 'UNKNOWN',
      prevKev: Boolean(f.kev),
      currKev: Boolean(currHit?.f?.kev)
    };
    resolvedFindings.push(item);
    diffs.push(item);
  }

  // 3. Build status regressions
  for (const app of currentApps) {
    const prevApp = prevAppMap.get(String(app.applicationId).toLowerCase());
    if (prevApp?.buildVerified && !app.buildVerified) {
      const reg = {
        snapshotDate,
        prevSnapshotDate,
        applicationId: app.applicationId,
        appName: app.appName || app.applicationId,
        findingId: 'BUILD_VERIFICATION',
        packageKey: app.ecosystem || 'unknown',
        packageUrl: app.gitRepoUrl || app.repoUrl || '',
        diffType: 'BUILD_REGRESSED',
        causeClassification: `${prevApp.buildStatus || 'BUILD_PASSED'} -> ${app.buildStatus || 'BUILD_FAILED'}`,
        prevSeverity: 'INFO',
        currSeverity: 'HIGH',
        prevKev: false,
        currKev: false
      };
      buildRegressions.push(reg);
      diffs.push(reg);
    }
  }

  const summary = {
    snapshotDate,
    prevSnapshotDate,
    taskType,
    totalApps: currentApps.length,
    openTotal: currOpen.size,
    prevOpenTotal: prevOpen.size,
    netDeltaOpen: currOpen.size - prevOpen.size,
    newCount: newFindings.length,
    newDisclosureCount: newFindings.filter((n) => n.diffType === 'NEW_DISCLOSURE').length,
    newDependencyCommitCount: newFindings.filter((n) => n.diffType === 'NEW_DEPENDENCY_COMMIT').length,
    resolvedCount: resolvedFindings.length,
    persistentCount: persistentFindings.length,
    escalatedCount: escalatedFindings.length,
    buildRegressionCount: buildRegressions.length
  };

  return {
    schemaVersion: '2.0.0',
    summary,
    newFindings,
    resolvedFindings,
    escalatedFindings,
    buildRegressions,
    persistentFindings,
    diffs
  };
}

export function renderDailyDiffMarkdown(diffReport) {
  const s = diffReport.summary;
  const deltaStr = s.netDeltaOpen === 0 ? '0' : s.netDeltaOpen > 0 ? `+${s.netDeltaOpen}` : String(s.netDeltaOpen);

  const lines = [
    `# Daily Cyber Vulnerability Diff — ${s.snapshotDate}`,
    '',
    `> **Daily Delta (${s.prevSnapshotDate || 'Initial Baseline'} -> ${s.snapshotDate}):** Open Findings **${s.openTotal}** (**${deltaStr}** vs prior) | **+${s.newCount} New** (${s.newDisclosureCount} Zero-Day/Disclosure, ${s.newDependencyCommitCount} Commit-Introduced) | **-${s.resolvedCount} Resolved** | **${s.escalatedCount} Escalated** | **${s.buildRegressionCount} Build Regressions**`,
    '',
    `- **Task Type:** \`${s.taskType}\` | **Applications Tracked:** **${s.totalApps}** | **Persistent Open:** **${s.persistentCount}**`,
    '',
    '## 1. Newly Appeared Findings',
    ...(diffReport.newFindings.length > 0
      ? [
          '',
          '| Application ID | Finding / CVE | Component / Resource | Severity | Classification |',
          '| :--- | :--- | :--- | :---: | :--- |',
          ...diffReport.newFindings.map((x) =>
            mdTableRow([
              `\`${x.applicationId}\``,
              `\`${x.findingId}\``,
              `\`${x.packageKey || '-'}\``,
              `**${x.currSeverity}**${x.currKev ? ' (KEV)' : ''}`,
              `\`${x.diffType}\``
            ])
          )
        ]
      : ['', '- None.']),
    '',
    '## 2. Severity / KEV Escalations & Build Regressions',
    ...(diffReport.escalatedFindings.length + diffReport.buildRegressions.length > 0
      ? [
          '',
          '| Application ID | Item | Type | Change |',
          '| :--- | :--- | :--- | :--- |',
          ...diffReport.escalatedFindings.map((x) =>
            mdTableRow([
              `\`${x.applicationId}\``,
              `\`${x.findingId}\``,
              '`SEVERITY_OR_KEV_ESCALATED`',
              `${x.prevSeverity}${x.prevKev ? ' (KEV)' : ''} -> **${x.currSeverity}${x.currKev ? ' (KEV)' : ''}**`
            ])
          ),
          ...diffReport.buildRegressions.map((x) =>
            mdTableRow([`\`${x.applicationId}\``, '`BUILD_VERIFICATION`', '`BUILD_REGRESSED`', x.causeClassification])
          )
        ]
      : ['', '- None.']),
    '',
    '## 3. Resolved Findings Since Previous Snapshot',
    ...(diffReport.resolvedFindings.length > 0
      ? [
          '',
          '| Application ID | Finding / CVE | Component / Resource | Prior Severity | Resolution |',
          '| :--- | :--- | :--- | :---: | :--- |',
          ...diffReport.resolvedFindings.map((x) =>
            mdTableRow([
              `\`${x.applicationId}\``,
              `\`${x.findingId}\``,
              `\`${x.packageKey || '-'}\``,
              x.prevSeverity,
              `\`${x.causeClassification}\``
            ])
          )
        ]
      : ['', '- None.']),
    ''
  ];

  return normalizeMarkdown(lines.join('\n'));
}
