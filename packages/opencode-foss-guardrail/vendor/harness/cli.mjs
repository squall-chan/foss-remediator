#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { detectAdapter } from './lib/adapter-loader.mjs';
import { parseCiCsvFile, groupByRepo } from './lib/csv-intake.mjs';
import { acquireRepo, acquireRepoAsync } from './lib/repo-manager.mjs';
import { mapWithConcurrency } from './lib/resilience.mjs';
import { buildRepoMap, queryDependencySlice } from './lib/repo-map.mjs';
import { buildCodeGraphSqlite, queryCodeGraphBySymbol, queryMethodParamContext } from './lib/code-graph-sqlite.mjs';
import { classifyTrack, compareVersions, normalizeScaInput } from './lib/sca-normalizer.mjs';
import {
  analyzeMajorUpgradeImpact,
  buildTrackEBlueprintPacket,
  generateNoFixProposal
} from './lib/impact-analyzer.mjs';
import { buildReachabilityTriagePacket } from './lib/semantic-reachability.mjs';
import { createOpenVexDocument, writeOpenVexFile } from './lib/openvex.mjs';
import { diffGoldenMaster, triageGoldenMasterDiff } from './lib/golden-master.mjs';
import { evaluateCiBehavioralGate } from './lib/ci-gate.mjs';
import { writeEvidenceBundle, writeHumanReviewReport } from './lib/evidence-bundler.mjs';
import { computeArchitecturalImpact } from './lib/architectural-narrative.mjs';
import { measureBlastRadius } from './lib/blast-radius.mjs';
import { runEnvPreflight } from './lib/env-preflight.mjs';
import {
  aggregatePortfolioResults,
  aggregateSavedPortfolio,
  collectAppResultsFromWorkspaces,
  retryFailedPortfolioApps,
  runParallelPortfolio,
  runSingleRepoDeterministicPipeline,
  writeExecutivePortfolioSummary
} from './lib/portfolio-orchestrator.mjs';
import { executeDeterministicCodemod } from './lib/codemod-executor.mjs';
import { exportDistilledRuleAsOpenRewriteYaml, verifyAndDistillCodemod } from './lib/codemod-distiller.mjs';
import { evaluateCisaSsvcDecision, prioritizePortfolioWithSsvc } from './lib/ssvc-prioritizer.mjs';
import {
  diffPublicApiSignatures,
  extractJarSignaturesViaJavap,
  intersectAbiDiffWithCodeGraph,
  parseDtsApiSignatures,
  parseJavapPublicOutput,
  parsePythonApiSignatures
} from './lib/abi-diff-analyzer.mjs';
import {
  buildCycloneDx16WithCdxaAndVex,
  emitInTotoDsseAttestation,
  generateEphemeralEd25519KeyPair,
  verifyDsseAttestation
} from './lib/attestation-emitter.mjs';
import { buildTieredPrPackagesForRepo } from './lib/tiered-pr-packager.mjs';
import {
  buildExecutiveDashboardData,
  exportExecutiveDashboardHtml,
  parseValueStreamMapFile,
  startExecutiveDashboardServer
} from './lib/executive-dashboard.mjs';
import {
  AVAILABLE_WIDGETS,
  buildDashboardGenerationPacket,
  DASHBOARD_PRESETS,
  DASHBOARD_THEMES,
  extractRichSqliteDashboardContext,
  generateDashboardFromSqlite
} from './lib/dashboard-generator.mjs';
import { reconcileSqliteSchema } from './lib/sqlite-schema-reconciler.mjs';
import { applySotaSqlitePragmas } from './lib/sqlite-optimizer.mjs';
import { draftGroundedGovernanceBrief } from './lib/governance-brief-drafter.mjs';
import { classifyAndPlanPrReviewThreads } from './lib/pr-review-resolver.mjs';
import { buildPortfolioExecutionPlan } from './lib/portfolio-scheduler.mjs';
import { clampWatchdogIntervalMs } from './lib/scheduler-watchdog.mjs';
import { loadIntelBundle, prefetchIntelBundle } from './lib/intel-prefetch.mjs';
import {
  buildQuarantineRecoveryPlan,
  detectNexusQuarantine
} from './lib/nexus-quarantine.mjs';
import { lookupReliableCveFix } from './lib/advisory-lookup.mjs';
import {
  discoverInternalRegistryUrls,
  finalizeExternalFixWithAllNexusDoubleCheck,
  queryExternalPublicRegistryFix,
  queryNexusAvailableVersions,
  reconcileFixWithNexus
} from './lib/nexus-registry.mjs';
import { evaluateSessionCompletion } from './lib/policy-engine.mjs';
import { enhanceReachability, enhanceReachabilityAsync } from './lib/native-reachability.mjs';
import {
  enrichCsvRowsWithSonatypeIq,
  enrichIqReportWithRemediationApi,
  extractCveDetailsFromIqReport,
  fetchSonatypeIqReport,
  summarizeSonatypeIqReport
} from './lib/sonatype-iq.mjs';
import { createIqDiscoveryCoordinator } from './lib/sonatype-iq-scanner.mjs';
import { resolveEffectivePomChain } from './lib/maven-bom-resolver.mjs';
import { loadSdlcContext } from './lib/sdlc-context.mjs';
import { openCyberLedger, renderAppVulnerabilityBreakdownMarkdown, renderExecutiveKpiMarkdown } from './lib/ledger-store.mjs';
import { discoverMarkdownSkills, listCyberTasks, redriveDeadLetters, runDailyCyberOrgScan } from './lib/cyber-core.mjs';
import {
  ackWakeQueueEvents,
  createOpenCodeV1WakeController,
  emitWakeUpEvent,
  formatCoalescedWakePrompt,
  pushWakeUpViaOpenCodeHttp,
  readPendingWakeQueue,
  resolveWakeBusDir
} from './lib/opencode-v1-wakeup.mjs';
import {
  certifyOntologyDraft,
  checkOntologyDrift,
  runOntologyBootstrap
} from './core/intelligence/ontology-bootstrap.mjs';
import { runSleepConsolidation } from './core/intelligence/memory-consolidator.mjs';
import {
  computeConstitutionalFingerprint,
  harvestAnonymizedEvalFixtures,
  runOfflineRsiEvolution
} from './core/intelligence/rsi-evolver.mjs';
import {
  auditTestSuiteQuality,
  evaluateTestConfidence,
  generateTestPlan
} from './lib/test-generator.mjs';
import { STRUCTURED_TEST_COMMENT_CONTRACT } from './lib/test-principles.mjs';
import {
  PHASES,
  TRACKS,
  getStateDir,
  initSession,
  loadState,
  recordBaselineQuarantine,
  recordBuildVerification,
  registerCve,
  transitionPhase
} from './lib/state-machine.mjs';

function parseArgs(argv) {
  const [cmd, ...rest] = argv;
  const opts = {};
  const positional = [];
  for (let i = 0; i < rest.length; i++) {
    const tok = rest[i];
    if (tok.startsWith('--')) {
      const k = tok.slice(2);
      const next = rest[i + 1];
      if (!next || next.startsWith('--')) opts[k] = true;
      else {
        opts[k] = next;
        i++;
      }
    } else {
      positional.push(tok);
    }
  }
  return { cmd, opts, positional };
}

function printJson(obj) {
  const pretty = Boolean(process.stdout.isTTY || process.env.FOSS_PRETTY_JSON === '1');
  process.stdout.write((pretty ? JSON.stringify(obj, null, 2) : JSON.stringify(obj)) + '\n');
}

async function main() {
  const { cmd, opts, positional } = parseArgs(process.argv.slice(2));
  if (!cmd || cmd === '--help' || cmd === 'help') {
    console.log(`FOSS Remediator Polyglot CLI

Usage:
  node harness/cli.mjs preflight --target <repoDir>
  node harness/cli.mjs sdlc-context --target <repoDir> [--agent-md <path>] [--confluence-map <map.json>] [--fetch-confluence]
  node harness/cli.mjs iq-query --report <sonatype-iq-url-or-json> [--cve <CVE-ID>] [--iq-map <map.json>]
  node harness/cli.mjs advisory-lookup --cve <CVE-ID> [--pkg <pkgKey>] [--ecosystem <eco>] [--live] [--advisory-map <map.json>]
  node harness/cli.mjs nexus-check --cve <CVE-ID> --pkg <pkgKey> --installed <ver> [--ecosystem <eco>] [--nexus-url <url>] [--nexus-map <map.json>] [--live]
  node harness/cli.mjs batch-intake --csv <report.csv> [--repo-map <map.json>] [--work-root <dir>]
  node harness/cli.mjs single-run --target <repoDir> [--csv <scan.csv>] [--nexus-url <url>] [--nexus-map <map.json>] [--auto-codemod] [--no-verify-build]
  node harness/cli.mjs codemod --target <repoDir> --pkg <pkgKey> --from <ver> --to <ver> [--cve <CVE-ID>] [--dry-run]
  node harness/cli.mjs test-audit --target <repoDir> [--cve <CVE-ID>] [--require-structured-comments]
  node harness/cli.mjs test-context --target <repoDir> --cve <CVE-ID>
  node harness/cli.mjs reachability-packet --target <repoDir> --cve <CVE-ID>
  node harness/cli.mjs track-e-blueprint --target <repoDir> --cve <CVE-ID>
  node harness/cli.mjs golden-diff-triage --target <repoDir> [--baseline <file>] [--candidate <file>] [--cve <CVE-ID>]
  node harness/cli.mjs ci-gate --target <repoDir> [--min-confidence 80] [--run-build] [--run-mutation] [--require-golden-master] [--require-structured-comments] [--coverage <file>] [--db-path <sqlite>]
  node harness/cli.mjs portfolio-run --csv <inventory.csv> [--repo-map <map.json>] [--iq-map <map.json>] [--confluence-map <map.json>] [--advisory-map <map.json>] [--nexus-map <map.json>] [--nexus-url <url>] [--db-path <sqlite-file>] [--data-dir <dir>] [--live-advisory] [--verify-build] [--use-worktree] [--enforce-cooldown] [--native-reachability] [--prefer-minor-over-vex] [--runtime-trace <file>] [--work-root <dir>] [--out-dir <dir>] [--concurrency auto] [--watchdog-interval-ms 15000] [--min-eol-months 3] [--no-aggregate] [--dry-run]
  node harness/cli.mjs daily-run --catalog <org-repos.csv> [--db-path <sqlite-file>] [--data-dir <dir>] [--concurrency auto] [--worker-id <id>] [--dynamic-queue] [--watchdog-interval-ms 15000] [--iq-concurrency 12] [--iq-rest-max-age-hours 72] [--iq-rest-require-commit-match] [--force-live-iq-discovery] [--post-scan-concurrency auto] [--notify-webhook <url>] [--wake-dir <dir>] [--opencode-url <url>] [--post-scan-iq] [--resume]
  node harness/cli.mjs dlq <list|inspect|stats|redrive|resolve|dismiss> [--db-path <sqlite-file>] [--id <dlqId|appId>] [--pattern <PATTERN>] [--catalog <org-repos.csv>]
  node harness/cli.mjs workflow <list|status> [--db-path <sqlite-file>] [--id <workflowId>]
  node harness/cli.mjs wakeup <emit|pending|ack|push|watch> [--wake-dir <dir>] [--opencode-url <url>] [--session-id <id>]
  node harness/cli.mjs code-graph --target <repoDir> [--pkg <pkgKey>] [--cve <CVE-ID>] [--symbol <query>]
  node harness/cli.mjs query <app-breakdown|executive-kpis|latest-by-app|daily-diff|trend|search-cve|repo-bundles|dlq-list|dlq-stats|workflow-status|agent-context|method-exposure|analysis-search|pass-history|bom-leverage|blast-graph|toxic-combos|regulatory-posture|canary-plan|endpoint-exposure|simulate-upgrade> [--db-path <sqlite-file>] [--app-id <id>] [--devs <N>] [--hours-per-day 5] [--role <architect|test-architect|remediator|reviewer>] [--org-unit <unit>] [--ecosystem <eco>] [--min-severity <HIGH|CRITICAL>] [--only-open] [--format <json|markdown>]
  node harness/cli.mjs portfolio-retry --csv <inventory.csv> --out-dir <dir> [--repo-map <map.json>] [--verify-build] [--concurrency auto] [--no-aggregate]
  node harness/cli.mjs portfolio-aggregate --out-dir <dir> [--repos <dir1,dir2,...>] [--run-id <id>]
  node harness/cli.mjs record-quarantine --target <repoDir> --cve <CVE-ID> --log <build-error-log-or-text> [--seal <file1,file2>]
  node harness/cli.mjs check-completion --target <repoDir>
  node harness/cli.mjs repo-map --target <repoDir> [--cve <CVE-ID>] [--max-tokens 1500]
  node harness/cli.mjs triage --target <repoDir> [--sca <sca-report.json>] [--csv <report.csv>] [--repo-url <url>] [--min-eol-months 3]
  node harness/cli.mjs impact --target <repoDir> --cve <CVE-ID> [--skip-maven]
  node harness/cli.mjs gen-tests --target <repoDir> --cve <CVE-ID> [--require-structured-comments] [--confidence]
  node harness/cli.mjs characterize --target <repoDir> [--test-class <name>]
  node harness/cli.mjs remediate --target <repoDir> --action <UPDATE_VERSION|REMOVE_DEPENDENCY> --pkg <pkgKey> [--version <ver>]
  node harness/cli.mjs verify --target <repoDir> [--no-exploits]
  node harness/cli.mjs rescan --target <repoDir> --cve <CVE-ID> [--skip-maven]
  node harness/cli.mjs vex --target <repoDir> --cve <CVE-ID> --purl <purl> --impact "<reason>"
  node harness/cli.mjs evidence --target <repoDir> --cve <CVE-ID> [--summary "<text>"]
  node harness/cli.mjs review-report --target <repoDir> [--test-summary "<text>"]
  node harness/cli.mjs diff-golden --baseline <base.json> --candidate <cand.json>
  node harness/cli.mjs status --target <repoDir>
`);
    return;
  }

  if (cmd === 'preflight') {
    const target = path.resolve(opts.target || positional[0] || '.');
    const res = await runEnvPreflight(target, { writeGuide: !opts['no-write'] });
    printJson(res);
    return;
  }

  if (cmd === 'sdlc-context') {
    const target = path.resolve(opts.target || positional[0] || '.');
    const confluenceMap = opts['confluence-map']
      ? JSON.parse(fs.readFileSync(opts['confluence-map'], 'utf8'))
      : {};
    const ctx = await loadSdlcContext(target, {
      extraAgentMdPaths: opts['agent-md'] ? [opts['agent-md']] : [],
      includeGlobal: Boolean(opts['include-global']),
      confluenceMap,
      fetchConfluence: Boolean(opts['fetch-confluence'])
    });
    printJson(ctx);
    return;
  }

  if (cmd === 'iq-query') {
    const reportRef = opts.report || positional[0];
    if (!reportRef && !opts.repo) throw new Error('--report <url-or-json-path> (or --repo <dir> --app-id <id>) is required');
    const iqReportMap = opts['iq-map'] ? JSON.parse(fs.readFileSync(opts['iq-map'], 'utf8')) : {};
    const iqBaseUrl = opts['iq-url'] || process.env.SONATYPE_IQ_URL || null;
    let fetched = reportRef
      ? await fetchSonatypeIqReport(reportRef, {
          iqReportMap,
          iqBaseUrl,
          offline: Boolean(opts.offline)
        })
      : { loaded: false, warning: 'No --report URL provided; attempting live Sonatype IQ build fallback.' };

    // Principle #2 & #9: Whenever REST API retrieval fails and a target repo is provided,
    // automatically fall back to executing `clm-maven-plugin:evaluate` / `nexus-iq-cli`!
    if (!fetched.loaded && opts.repo) {
      const targetRepo = path.resolve(opts.repo);
      const det = await detectAdapter(targetRepo);
      const appId = opts['app-id'] || path.basename(targetRepo);
      const coord = createIqDiscoveryCoordinator({ restDiscoveryFirst: false });
      const liveScan = await coord.discoverForApplication({
        repoDir: targetRepo,
        repoUrl: targetRepo,
        ecosystem: det.ecosystem,
        applicationId: appId,
        appName: appId,
        iqServerUrl: iqBaseUrl,
        preferRestDiscovery: false,
        offline: Boolean(opts.offline)
      });
      if (liveScan?.iqRawData) {
        fetched = {
          loaded: true,
          source: `clm-build-fallback(${liveScan.discoverySource})`,
          data: liveScan.iqRawData,
          reportUrl: liveScan.reportUrl || reportRef || null
        };
      } else if ((liveScan?.discoveredRows || []).length > 0) {
        printJson({
          loaded: true,
          source: `clm-build-fallback(${liveScan.discoverySource})`,
          reportUrl: liveScan.reportUrl || reportRef || null,
          cves: liveScan.discoveredRows
        });
        return;
      }
    }

    if (!fetched.loaded) {
      printJson({ loaded: false, reportUrl: reportRef || null, warning: fetched.warning });
      process.exitCode = 1;
      return;
    }
    if (fetched.source === 'http-api' && !opts.offline) {
      await enrichIqReportWithRemediationApi(fetched, {
        targetCves: opts.cve ? [opts.cve] : null,
        offline: Boolean(opts.offline)
      });
    }
    const effectiveReportUrl = fetched.reportUrl || reportRef || null;
    if (opts.cve) {
      const detail = extractCveDetailsFromIqReport(fetched.data, {
        cveId: opts.cve,
        packageKey: opts.pkg || null,
        reportUrl: effectiveReportUrl
      });
      printJson({ loaded: true, source: fetched.source, ...detail });
    } else {
      const summary = summarizeSonatypeIqReport(fetched.data, { reportUrl: effectiveReportUrl });
      printJson({ loaded: true, source: fetched.source, ...summary });
    }
    return;
  }

  if (cmd === 'advisory-lookup') {
    const cveId = String(opts.cve || positional[0] || '').toUpperCase();
    if (!cveId) throw new Error('--cve <CVE-ID> is required');
    const advisoryMap = opts['advisory-map'] ? JSON.parse(fs.readFileSync(opts['advisory-map'], 'utf8')) : {};
    const res = await lookupReliableCveFix(cveId, {
      packageKey: opts.pkg || null,
      ecosystem: opts.ecosystem || null,
      installedVersion: opts.installed || null,
      advisoryMap,
      allowNetwork: Boolean(opts.live)
    });
    printJson(res);
    return;
  }

  if (cmd === 'nexus-check') {
    const cveId = String(opts.cve || '').toUpperCase();
    if (!cveId || !opts.pkg) throw new Error('--cve <CVE-ID> and --pkg <pkgKey> are required');
    const advisoryMap = opts['advisory-map'] ? JSON.parse(fs.readFileSync(opts['advisory-map'], 'utf8')) : {};
    const nexusVersionMap = opts['nexus-map'] ? JSON.parse(fs.readFileSync(opts['nexus-map'], 'utf8')) : {};
    const resolvedInternalNexusUrls = discoverInternalRegistryUrls({
      repoDir: opts.repo || opts.target || null,
      nexusUrl: opts['nexus-url'] || null,
      nexusUrls: opts['nexus-urls'] || process.env.NEXUS_URLS || null
    });
    const [advisory, nexusInfo] = await Promise.all([
      lookupReliableCveFix(cveId, {
        packageKey: opts.pkg,
        ecosystem: opts.ecosystem || null,
        installedVersion: opts.installed || null,
        advisoryMap,
        allowNetwork: Boolean(opts.live)
      }),
      queryNexusAvailableVersions({
        ecosystem: opts.ecosystem || null,
        packageKey: opts.pkg,
        nexusUrl: null,
        nexusUrls: resolvedInternalNexusUrls.length > 0 ? resolvedInternalNexusUrls : null,
        nexusVersionMap
      })
    ]);
    let reconciliation = reconcileFixWithNexus({
      ecosystem: opts.ecosystem || null,
      packageKey: opts.pkg,
      installedVersion: opts.installed || '0.0.0',
      reliableFixedVersions: advisory.fixedVersions,
      advisoryReferences: advisory.references || [],
      nexusInfo,
      minEolMonths: Number(opts['min-eol-months'] || 3),
      enforceCooldown: !opts['no-cooldown'],
      isKev: Boolean(advisory.kev),
      referenceDate: opts['ref-date'] || new Date().toISOString().slice(0, 10)
    });
    // Best-effort external reliable fix lookup + MANDATORY double-check across ALL configured internal Nexus servers!
    if (
      !reconciliation.selectedVersion &&
      (reconciliation.status === 'RELIABLE_FIX_MISSING_IN_NEXUS' || reconciliation.status === 'NO_FIX_AVAILABLE')
    ) {
      reconciliation = await finalizeExternalFixWithAllNexusDoubleCheck({
        reconciliation,
        ecosystem: opts.ecosystem || null,
        packageKey: opts.pkg,
        installedVersion: opts.installed || '0.0.0',
        advisoryReferences: advisory.references || [],
        nexusInfo,
        nexusUrls: resolvedInternalNexusUrls,
        allowExternalNetwork: Boolean(opts.live),
        offline: Boolean(opts.offline),
        minEolMonths: Number(opts['min-eol-months'] || 3),
        referenceDate: opts['ref-date'] || new Date().toISOString().slice(0, 10)
      });
    }
    printJson({
      advisory,
      nexusInfo,
      reconciliation,
      internalNexusExhaustion: reconciliation.internalNexusExhaustion || null,
      externalFixVersion: !reconciliation.selectedVersion ? reconciliation.externalFixVersion || null : null,
      externalFixUrl: !reconciliation.selectedVersion ? reconciliation.externalFixUrl || null : null,
      externalLatestMinorVersion: !reconciliation.selectedVersion ? reconciliation.externalLatestMinorVersion || null : null,
      externalLatestMajorVersion: !reconciliation.selectedVersion ? reconciliation.externalLatestMajorVersion || null : null,
      externalMinorPackageUrl: !reconciliation.selectedVersion ? reconciliation.externalMinorPackageUrl || null : null,
      externalMajorPackageUrl: !reconciliation.selectedVersion ? reconciliation.externalMajorPackageUrl || null : null,
      externalTierCategory: !reconciliation.selectedVersion ? reconciliation.externalTierCategory || 'NONE' : 'NONE',
      externalFixRecordOnly: Boolean(!reconciliation.selectedVersion && reconciliation.externalFixRecordOnly),
      applyExternalFix: false
    });
    return;
  }

  if (cmd === 'batch-intake') {
    const csvPath = opts.csv || positional[0];
    if (!csvPath) throw new Error('--csv <path> is required');
    const repoMap = opts['repo-map'] ? JSON.parse(fs.readFileSync(opts['repo-map'], 'utf8')) : {};
    const workRoot = opts['work-root'] || path.resolve('.foss-remediator/workspaces');
    const runId = opts['run-id'] || new Date().toISOString().slice(0, 10);
    const { rows, warnings } = parseCiCsvFile(csvPath);
    const grouped = groupByRepo(rows);
    const groupedEntries = Array.from(grouped.entries());
    const intakeConcurrency =
      opts.concurrency && opts.concurrency !== 'auto' ? Math.max(1, Number(opts.concurrency) || 12) : 12;
    const acquired = await mapWithConcurrency(groupedEntries, intakeConcurrency, async ([repoUrl, repoRows]) => {
      const baseBranch = repoRows.find((r) => r.branch)?.branch || opts['base-branch'] || 'main';
      const res = await acquireRepoAsync(repoUrl, { workRoot, repoMap, runId, baseBranch });
      if (!loadState(res.repoDir)) {
        initSession(res.repoDir, { ecosystem: 'pending', repoUrl, branch: res.branch });
      }
      return { ...res, cves: repoRows.map((r) => r.cveId) };
    });
    printJson({ runId, totalRows: rows.length, warnings, repositories: acquired });
    return;
  }

  if (cmd === 'prefetch-intel') {
    const csvPath = opts.csv || positional[0];
    if (!csvPath) throw new Error('--csv <path> is required');
    const manifest = await prefetchIntelBundle({
      csvPath: path.resolve(csvPath),
      outDir: opts['out-dir'] ? path.resolve(opts['out-dir']) : undefined,
      iqBaseUrl: opts['iq-url'] || process.env.SONATYPE_IQ_URL || null,
      nexusUrl: opts['nexus-url'] || process.env.NEXUS_URL || null,
      nexusUrls: opts['nexus-urls'] || process.env.NEXUS_URLS || null,
      allowLiveAdvisory: !opts['no-live-advisory']
    });
    printJson(manifest);
    return;
  }

  if (cmd === 'portfolio-plan') {
    const csvPath = opts.csv || positional[0];
    if (!csvPath) throw new Error('--csv <path> is required');
    const repoMap = opts['repo-map'] ? JSON.parse(fs.readFileSync(opts['repo-map'], 'utf8')) : {};
    const { rows, warnings } = parseCiCsvFile(path.resolve(csvPath));
    const grouped = groupByRepo(rows);
    const entries = Array.from(grouped.entries()).map(([repoUrl, repoRows]) => ({
      repoUrl,
      appName: repoRows.find((r) => r.appName)?.appName || repoUrl.replace(/\.git$/i, '').split(/[\\/]/).filter(Boolean).pop(),
      rows: repoRows
    }));
    const preResolvedParentModels = {};
    for (const entry of entries) {
      const localSrc = repoMap[entry.repoUrl] || (fs.existsSync(entry.repoUrl) ? entry.repoUrl : null);
      if (localSrc && fs.existsSync(path.join(localSrc, 'pom.xml'))) {
        try {
          preResolvedParentModels[entry.repoUrl] = resolveEffectivePomChain(
            fs.readFileSync(path.join(localSrc, 'pom.xml'), 'utf8'),
            { repoDir: localSrc }
          );
        } catch {
          // non-fatal
        }
      }
    }
    const plan = buildPortfolioExecutionPlan(entries, {
      repoMap,
      effectiveParentModels: preResolvedParentModels,
      maxConcurrency: opts.concurrency && opts.concurrency !== 'auto' ? Number(opts.concurrency) : 'auto',
      reserveRatio: opts['reserve-ratio'] != null ? Number(opts['reserve-ratio']) : null,
      verifyBuild: !(opts['skip-build-unsafe'] || opts['no-verify-build'])
    });
    printJson({ warnings, ...plan });
    return;
  }

  if (cmd === 'portfolio-run') {
    const csvPath = opts.csv || positional[0];
    if (!csvPath) throw new Error('--csv <path> is required');
    const repoMap = opts['repo-map'] ? JSON.parse(fs.readFileSync(opts['repo-map'], 'utf8')) : {};
    const iqReportMap = opts['iq-map'] ? JSON.parse(fs.readFileSync(opts['iq-map'], 'utf8')) : {};
    const confluenceMap = opts['confluence-map']
      ? JSON.parse(fs.readFileSync(opts['confluence-map'], 'utf8'))
      : {};
    const advisoryMap = opts['advisory-map'] ? JSON.parse(fs.readFileSync(opts['advisory-map'], 'utf8')) : {};
    const nexusVersionMap = opts['nexus-map'] ? JSON.parse(fs.readFileSync(opts['nexus-map'], 'utf8')) : {};
    const runtimeTrace = opts['runtime-trace'] ? fs.readFileSync(path.resolve(opts['runtime-trace']), 'utf8') : null;
    const res = await runParallelPortfolio({
      csvPath: path.resolve(csvPath),
      repoMap,
      iqReportMap,
      iqBaseUrl: opts['iq-url'] || process.env.SONATYPE_IQ_URL || null,
      confluenceMap,
      advisoryMap,
      allowLiveAdvisory: Boolean(opts['live-advisory']),
      nexusUrl: opts['nexus-url'] || null,
      nexusUrls: opts['nexus-urls'] || process.env.NEXUS_URLS || null,
      nexusVersionMap,
      enforceCooldown: opts['no-cooldown'] ? false : true,
      parentOnlyStrict: Boolean(opts['parent-only-strict']),
      enableNativeReachability: Boolean(opts['native-reachability']),
      preferMinorOverVex: Boolean(opts['prefer-minor-over-vex']),
      runtimeTrace,
      useWorktree: Boolean(opts['use-worktree']),
      mirrorDir: opts['mirror-dir'] ? path.resolve(opts['mirror-dir']) : process.env.FOSS_GIT_MIRROR_DIR || null,
      diskCacheDir: opts['disk-cache-dir'] ? path.resolve(opts['disk-cache-dir']) : process.env.FOSS_DISK_CACHE_DIR || null,
      enableCasCache:
        opts['no-cas-cache'] || opts['force-rebuild']
          ? false
          : Boolean(opts['cas-cache']) || process.env.FOSS_ENABLE_CAS_CACHE === 'true',
      maxBisectRounds: opts['max-bisect-rounds'] != null ? Number(opts['max-bisect-rounds']) : undefined,
      maxBisectDurationMs: opts['max-bisect-duration-ms'] != null ? Number(opts['max-bisect-duration-ms']) : undefined,
      speculativePrefetch: !opts['no-speculative-prefetch'],
      workRoot: opts['work-root'] ? path.resolve(opts['work-root']) : undefined,
      outDir: opts['out-dir'] ? path.resolve(opts['out-dir']) : path.resolve('.foss-remediator/portfolio'),
      concurrency: opts.concurrency && opts.concurrency !== 'auto' ? Number(opts.concurrency) : 'auto',
      reserveRatio: opts['reserve-ratio'] != null ? Number(opts['reserve-ratio']) : null,
      baseBranch: opts['base-branch'] || 'main',
      verifyBuild: !(opts['skip-build-unsafe'] || opts['no-verify-build']),
      postScanIq: Boolean(opts['post-scan-iq']),
      postScanConcurrency: opts['post-scan-concurrency'] != null && opts['post-scan-concurrency'] !== 'auto' ? Number(opts['post-scan-concurrency']) : null,
      appTimeoutMs: opts['app-timeout-ms'] != null ? Number(opts['app-timeout-ms']) : Number(process.env.FOSS_APP_TIMEOUT_MS || 1_800_000),
      buildTimeoutMs: opts['build-timeout-ms'] != null ? Number(opts['build-timeout-ms']) : null,
      allowAutoCodemod: Boolean(opts['auto-codemod']),
      enableDynamicOodaLoop: Boolean(opts['dynamic-ooda']),
      emitTieredPrPackages: Boolean(opts['emit-tiered-packages'] || opts['emit-tiered-pr']),
      workspaceOutputRoot: opts['workspace-root'] ? path.resolve(opts['workspace-root']) : null,
      compressTieredPackages: !opts['no-compress'],
      removeOriginalAfterCompress: !opts['keep-uncompressed'],
      maxAppRetries: opts['max-app-retries'] != null ? Number(opts['max-app-retries']) : 2,
      evidenceDir: opts['evidence-dir'] ? path.resolve(opts['evidence-dir']) : null,
      notifyWebhookUrl: opts['notify-webhook'] || process.env.FOSS_NOTIFY_WEBHOOK_URL || null,
      notifyFormat: opts['notify-format'] || process.env.FOSS_NOTIFY_FORMAT || 'auto',
      notifyEvents: opts['notify-events'] || process.env.FOSS_NOTIFY_EVENTS || null,
      wakeDir: opts['wake-dir'] ? path.resolve(opts['wake-dir']) : process.env.FOSS_WAKE_DIR || null,
      opencodeServerUrl: opts['opencode-url'] || process.env.OPENCODE_SERVER_URL || null,
      opencodeSessionId: opts['opencode-session'] || opts['session-id'] || process.env.OPENCODE_SESSION_ID || null,
      showProgress: !opts.quiet,
      heartbeatIntervalMs: opts['no-heartbeat'] ? 0 : opts['heartbeat-ms'] != null ? Number(opts['heartbeat-ms']) : 5000,
      enableWatchdog: !opts['no-watchdog'],
      watchdogOptions: {
        tickIntervalMs: clampWatchdogIntervalMs(opts['watchdog-interval-ms']),
        ...(opts['watchdog-disk-min-mb'] != null ? { diskMinFreeMb: Number(opts['watchdog-disk-min-mb']) } : {})
      },
      minEolMonths: Number(opts['min-eol-months'] || 3),
      referenceDate: opts['ref-date'] || new Date().toISOString().slice(0, 10),
      runId: opts['run-id'] || null,
      applyQuickWins: !opts['dry-run'],
      skipAggregate: Boolean(opts['no-aggregate']),
      offline: Boolean(opts.offline),
      intelDir: opts['intel-dir'] ? path.resolve(opts['intel-dir']) : null,
      dataDir: opts.store || opts['data-dir'] ? path.resolve(opts.store || opts['data-dir']) : null,
      dbPath: opts['db-path'] ? path.resolve(opts['db-path']) : null,
      ontologyDir: opts['ontology-dir'] ? path.resolve(opts['ontology-dir']) : null,
      appFilter: opts.apps ? String(opts.apps).split(',').map((s) => s.trim()).filter(Boolean) : null
    });
    if (!res.aggregated) {
      printJson({
        runId: res.runId,
        aggregated: false,
        warnings: res.warnings,
        appResultsDir: res.appResultsDir,
        apps: res.apps.map((a) => ({
          appName: a.appName,
          ecosystem: a.ecosystem,
          status: a.status,
          error: a.error || null,
          cveCount: (a.cves || []).length
        }))
      });
      return;
    }
    printJson({
      runId: res.runId,
      aggregated: true,
      warnings: res.warnings,
      appResultsDir: res.appResultsDir,
      summary: {
        totalApps: res.metrics.totalApps,
        succeededApps: res.metrics.succeededApps,
        failedApps: res.metrics.failedApps,
        buildVerifiedApps: (res.metrics.apps || []).filter(
          (a) => a.buildVerified === true || a.buildStatus === 'BUILD_PASSED' || a.buildStatus === 'BUILD_PASSED_AFTER_QUARANTINE_UNBLOCK'
        ).length,
        concurrency: res.metrics.concurrency,
        schedulingStrategy: res.executionPlan?.strategy || 'PARALLEL_SINGLE_WAVE',
        schedulingMode: res.executionPlan?.schedulingMode || 'EVENT_DRIVEN_DAG',
        workStealingMode: res.executionPlan?.workStealingMode || 'MULTI_LANE_WORK_STEALING',
        workStealingSummary: res.executionPlan?.workStealingSummary || null,
        watchdogSummary: res.executionPlan?.watchdogSummary || null,
        pipelineMode: res.executionPlan?.pipelineMode || 'FIVE_LANE_PIPELINED_DAG',
        totalWaves: res.executionPlan?.totalWaves || 1,
        barrierStallsAvoided: res.executionPlan?.barrierStallsAvoided || 0,
        speculativePrefetchedCount: res.executionPlan?.speculativePrefetchedCount || 0,
        postScanOverlaps: res.executionPlan?.postScanOverlaps || 0,
        deferredRetriesAttempted: res.executionPlan?.deferredRetriesAttempted || 0,
        deferredRetriesRecovered: res.executionPlan?.deferredRetriesRecovered || 0,
        casCacheHits: res.executionPlan?.casCacheHits || 0,
        playbooksCreated: res.executionPlan?.playbooksCreated || 0,
        playbooksReused: res.executionPlan?.playbooksReused || 0,
        durationMs: res.metrics.durationMs,
        totalCves: res.metrics.totalCves,
        sharedCvesCount: (res.metrics.sharedCves || []).length,
        uniqueOnlyCveCount: res.metrics.uniqueOnlyCveCount,
        quarantinedTotal: res.metrics.quarantinedTotal,
        clearedTotal: res.metrics.clearedTotal,
        remainingTotal: res.metrics.remainingTotal,
        clearanceRatePct: res.metrics.clearanceRatePct,
        remainingByCriticality: res.metrics.remainingByCriticality
      },
      runLogPath: res.runLogPath || null,
      evidenceBundlesDir: res.evidenceBundlesDir || null,
      perRepoEvidenceBundles: res.perRepoEvidenceBundles || [],
      notifierStats: res.notifierStats || null,
      outputs: res.outputs
    });
    return;
  }

  if (cmd === 'portfolio-retry') {
    const csvPath = opts.csv || positional[0];
    if (!csvPath) throw new Error('--csv <path> is required');
    const outDir = path.resolve(opts['out-dir'] || '.foss-remediator/portfolio');
    const repoMap = opts['repo-map'] ? JSON.parse(fs.readFileSync(opts['repo-map'], 'utf8')) : {};
    const iqReportMap = opts['iq-map'] ? JSON.parse(fs.readFileSync(opts['iq-map'], 'utf8')) : {};
    const confluenceMap = opts['confluence-map']
      ? JSON.parse(fs.readFileSync(opts['confluence-map'], 'utf8'))
      : {};
    const advisoryMap = opts['advisory-map'] ? JSON.parse(fs.readFileSync(opts['advisory-map'], 'utf8')) : {};
    const nexusVersionMap = opts['nexus-map'] ? JSON.parse(fs.readFileSync(opts['nexus-map'], 'utf8')) : {};
    const res = await retryFailedPortfolioApps({
      csvPath: path.resolve(csvPath),
      outDir,
      workRoot: opts['work-root'] ? path.resolve(opts['work-root']) : undefined,
      repoMap,
      iqReportMap,
      iqBaseUrl: opts['iq-url'] || process.env.SONATYPE_IQ_URL || null,
      confluenceMap,
      advisoryMap,
      allowLiveAdvisory: Boolean(opts['live-advisory']),
      nexusUrl: opts['nexus-url'] || null,
      nexusUrls: opts['nexus-urls'] || process.env.NEXUS_URLS || null,
      nexusVersionMap,
      enforceCooldown: opts['no-cooldown'] ? false : true,
      parentOnlyStrict: Boolean(opts['parent-only-strict']),
      concurrency: opts.concurrency && opts.concurrency !== 'auto' ? Number(opts.concurrency) : 'auto',
      reserveRatio: opts['reserve-ratio'] != null ? Number(opts['reserve-ratio']) : null,
      baseBranch: opts['base-branch'] || 'main',
      verifyBuild: !(opts['skip-build-unsafe'] || opts['no-verify-build']),
      postScanIq: Boolean(opts['post-scan-iq']),
      postScanConcurrency: opts['post-scan-concurrency'] != null && opts['post-scan-concurrency'] !== 'auto' ? Number(opts['post-scan-concurrency']) : null,
      appTimeoutMs: opts['app-timeout-ms'] != null ? Number(opts['app-timeout-ms']) : Number(process.env.FOSS_APP_TIMEOUT_MS || 1_800_000),
      buildTimeoutMs: opts['build-timeout-ms'] != null ? Number(opts['build-timeout-ms']) : null,
      allowAutoCodemod: Boolean(opts['auto-codemod']),
      enableDynamicOodaLoop: Boolean(opts['dynamic-ooda']),
      emitTieredPrPackages: Boolean(opts['emit-tiered-packages'] || opts['emit-tiered-pr']),
      workspaceOutputRoot: opts['workspace-root'] ? path.resolve(opts['workspace-root']) : null,
      compressTieredPackages: !opts['no-compress'],
      removeOriginalAfterCompress: !opts['keep-uncompressed'],
      maxAppRetries: opts['max-app-retries'] != null ? Number(opts['max-app-retries']) : 2,
      evidenceDir: opts['evidence-dir'] ? path.resolve(opts['evidence-dir']) : null,
      notifyWebhookUrl: opts['notify-webhook'] || process.env.FOSS_NOTIFY_WEBHOOK_URL || null,
      notifyFormat: opts['notify-format'] || process.env.FOSS_NOTIFY_FORMAT || 'auto',
      notifyEvents: opts['notify-events'] || process.env.FOSS_NOTIFY_EVENTS || null,
      wakeDir: opts['wake-dir'] ? path.resolve(opts['wake-dir']) : process.env.FOSS_WAKE_DIR || null,
      opencodeServerUrl: opts['opencode-url'] || process.env.OPENCODE_SERVER_URL || null,
      opencodeSessionId: opts['opencode-session'] || opts['session-id'] || process.env.OPENCODE_SESSION_ID || null,
      showProgress: !opts.quiet,
      heartbeatIntervalMs: opts['no-heartbeat'] ? 0 : opts['heartbeat-ms'] != null ? Number(opts['heartbeat-ms']) : 5000,
      enableWatchdog: !opts['no-watchdog'],
      watchdogOptions: {
        tickIntervalMs: clampWatchdogIntervalMs(opts['watchdog-interval-ms']),
        ...(opts['watchdog-disk-min-mb'] != null ? { diskMinFreeMb: Number(opts['watchdog-disk-min-mb']) } : {})
      },
      minEolMonths: Number(opts['min-eol-months'] || 3),
      referenceDate: opts['ref-date'] || new Date().toISOString().slice(0, 10),
      runId: opts['run-id'] || null,
      applyQuickWins: !opts['dry-run'],
      skipAggregate: Boolean(opts['no-aggregate']),
      offline: Boolean(opts.offline),
      intelDir: opts['intel-dir'] ? path.resolve(opts['intel-dir']) : null,
      dataDir: opts.store || opts['data-dir'] ? path.resolve(opts.store || opts['data-dir']) : null,
      dbPath: opts['db-path'] ? path.resolve(opts['db-path']) : null,
      ontologyDir: opts['ontology-dir'] ? path.resolve(opts['ontology-dir']) : null
    });
    printJson({
      retriedApps: res.retriedApps,
      aggregated: Boolean(res.aggregated ?? res.outputs),
      ...(res.metrics
        ? {
            summary: {
              totalApps: res.metrics.totalApps,
              succeededApps: res.metrics.succeededApps,
              failedApps: res.metrics.failedApps,
              totalCves: res.metrics.totalCves,
              clearedTotal: res.metrics.clearedTotal,
              remainingTotal: res.metrics.remainingTotal,
              remainingByCriticality: res.metrics.remainingByCriticality
            }
          }
        : {}),
      ...(res.outputs ? { outputs: res.outputs } : {})
    });
    return;
  }

  if (cmd === 'portfolio-aggregate') {
    const outDir = path.resolve(opts['out-dir'] || '.foss-remediator/portfolio');
    const rawRepos = opts.repos || positional[0] || '';
    const repoDirs = String(rawRepos)
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    const res = aggregateSavedPortfolio({
      outDir,
      repoDirs,
      runId: opts['run-id'] || null
    });
    printJson({
      runId: res.runId,
      totalApps: res.metrics.totalApps,
      succeededApps: res.metrics.succeededApps,
      failedApps: res.metrics.failedApps,
      totalCves: res.metrics.totalCves,
      sharedCvesCount: (res.metrics.sharedCves || []).length,
      quarantinedTotal: res.metrics.quarantinedTotal,
      clearedTotal: res.metrics.clearedTotal,
      remainingTotal: res.metrics.remainingTotal,
      remainingByCriticality: res.metrics.remainingByCriticality,
      runLogPath: res.runLogPath || null,
      evidenceBundlesDir: res.evidenceBundlesDir || null,
      perRepoEvidenceBundles: res.perRepoEvidenceBundles || [],
      notifierStats: res.notifierStats || null,
      outputs: res.outputs
    });
    return;
  }

  if (cmd === 'record-quarantine') {
    const target = path.resolve(opts.target || '.');
    const cveId = String(opts.cve || '').toUpperCase();
    if (!cveId) throw new Error('--cve <CVE-ID> is required');
    const logInput = opts.log || '';
    const logText = logInput && fs.existsSync(logInput) ? fs.readFileSync(logInput, 'utf8') : String(logInput);
    const detected = detectNexusQuarantine({ output: logText });
    const sealedFiles = opts.seal ? String(opts.seal).split(',').map((s) => s.trim()).filter(Boolean) : [];
    const state = recordBaselineQuarantine(target, cveId, {
      vendor: detected.vendor || 'sonatype-nexus-firewall',
      quarantinedArtifacts: detected.quarantinedArtifacts,
      detail: detected.rawExcerpt || logText,
      sealedFiles
    });
    const cve = state.cves[cveId];
    const recoveryPlan = buildQuarantineRecoveryPlan({
      track: cve.track,
      cveId,
      packageKey: cve.packageKey,
      installedVersion: cve.installedVersion,
      targetVersion: cve.targetVersion,
      quarantineInfo: detected
    });
    printJson({ recorded: true, cveId, phase: cve.phase, detected, recoveryPlan });
    return;
  }

  if (cmd === 'repo-map') {
    const target = path.resolve(opts.target || positional[0] || '.');
    const det = await detectAdapter(target);
    const map = buildRepoMap(target, { ecosystem: det.ecosystem });
    if (opts.cve) {
      const enriched = normalizeScaInput([{ cveId: opts.cve }], { format: 'csv' })[0];
      const slice = queryDependencySlice(map, {
        repoDir: target,
        importPrefixes: enriched.importPrefixes,
        symbolPatterns: enriched.vulnerableSymbols,
        maxTokens: Number(opts['max-tokens'] || 1500)
      });
      printJson({ ecosystem: det.ecosystem, summary: map.summary, slice });
    } else {
      printJson({ ecosystem: det.ecosystem, summary: map.summary, cachedAt: path.join(getStateDir(target), 'repo-map.json') });
    }
    return;
  }

  if (cmd === 'triage') {
    const target = path.resolve(opts.target || positional[0] || '.');
    const det = await detectAdapter(target);
    const repoMap = buildRepoMap(target, { ecosystem: det.ecosystem });
    const inv = await det.adapter.inventory(target, { skipMavenExec: Boolean(opts['skip-maven']) });
    const minEolMonths = Number(opts['min-eol-months'] || 3);
    const referenceDate = opts['ref-date'] || new Date().toISOString().slice(0, 10);

    const existingState = loadState(target);
    const filterRepoUrl = opts['repo-url'] || existingState?.repoUrl || null;

    let rawInput;
    let format = 'auto';
    let iqSummary = null;
    if (opts.csv) {
      const parsed = parseCiCsvFile(opts.csv).rows;
      const scoped = filterRepoUrl ? parsed.filter((r) => r.repoUrl === filterRepoUrl) : parsed;
      const intelBundle = loadIntelBundle(opts['intel-dir'] ? path.resolve(opts['intel-dir']) : null, {
        baseDir: path.dirname(path.resolve(opts.csv))
      });
      const explicitIqMap = opts['iq-map'] ? JSON.parse(fs.readFileSync(opts['iq-map'], 'utf8')) : {};
      const iqReportMap = { ...intelBundle.iqReportMap, ...explicitIqMap };
      const enriched = await enrichCsvRowsWithSonatypeIq(scoped, {
        iqReportMap,
        iqBaseUrl: opts['iq-url'] || process.env.SONATYPE_IQ_URL || null,
        intelDir: intelBundle.intelDir,
        offline: Boolean(opts.offline),
        baseDir: path.dirname(path.resolve(opts.csv))
      });
      rawInput = enriched.rows;
      iqSummary = enriched.iqSummary;
      format = 'csv';
    } else {
      const scaPath = opts.sca || path.join(target, 'sca-report.json');
      rawInput = JSON.parse(fs.readFileSync(scaPath, 'utf8'));
    }

    if (!existingState) {
      initSession(target, { ecosystem: det.ecosystem, repoUrl: filterRepoUrl, policy: { minEolMonths } });
    }
    const confluenceMap = opts['confluence-map']
      ? JSON.parse(fs.readFileSync(opts['confluence-map'], 'utf8'))
      : {};
    const sdlcContext = await loadSdlcContext(target, {
      extraAgentMdPaths: opts['agent-md'] ? [opts['agent-md']] : [],
      confluenceMap,
      fetchConfluence: Boolean(opts['fetch-confluence'])
    });
    const findings = normalizeScaInput(rawInput, { format, repoInventory: inv });
    if (det.ecosystem === 'java-maven' && fs.existsSync(path.join(target, 'pom.xml'))) {
      try {
        const effParent = resolveEffectivePomChain(fs.readFileSync(path.join(target, 'pom.xml'), 'utf8'), { repoDir: target });
        const mgd = new Map(
          Object.entries(effParent?.effectiveManagedVersions || {}).map(([k, v]) => [k.toLowerCase(), String(v).trim()])
        );
        for (const f of findings) {
          if ((!f.installedVersion || f.installedVersion === 'managed' || f.installedVersion === 'unknown') && f.packageKey) {
            const hit = mgd.get(String(f.packageKey).toLowerCase());
            if (hit) f.installedVersion = hit;
          }
        }
        if (effParent?.grandparents?.length && inv.bomGraph) {
          inv.bomGraph = { ...inv.bomGraph, grandparents: effParent.grandparents };
        }
      } catch {
        // non-fatal
      }
    }
    const triaged = [];

    const runtimeTrace = opts['runtime-trace'] ? fs.readFileSync(path.resolve(opts['runtime-trace']), 'utf8') : null;
    for (const f of findings) {
      const baseReach = await det.adapter.reachability(target, f, {
        coConsumers: inv.coConsumers,
        bomGraph: inv.bomGraph || null
      });
      const reach = await enhanceReachabilityAsync({
        repoDir: target,
        repoMap,
        ecosystem: det.ecosystem,
        finding: f,
        baseReachability: baseReach,
        inventory: inv,
        enableNativeTools: Boolean(opts['native-reachability']),
        runtimeTrace
      });
      const route = classifyTrack(f, reach, {
        referenceDate,
        minEolMonths,
        preferMinorOverVex: Boolean(opts['prefer-minor-over-vex'])
      });
      const prevPhase = loadState(target)?.cves?.[f.cveId]?.phase;
      registerCve(target, {
        cveId: f.cveId,
        packageKey: f.packageKey,
        installedVersion: f.installedVersion,
        targetVersion: route.targetVersion,
        track: route.track,
        tier: route.tier,
        severity: f.severity || null,
        slaDueDate: f.slaDueDate || null,
        sonatypeIqReport: f.sonatypeIqReport || null,
        iqDetail: f.iqDetail || null,
        reachability: reach.status,
        reachabilityProof: {
          verdictLevel: reach.verdictLevel,
          confidence: reach.confidence,
          vexEligible: reach.vexEligible,
          deadRemovalEligible: reach.deadRemovalEligible,
          graphResolved: reach.graphResolved,
          runtimeConfirmed: reach.runtimeConfirmed,
          runtimeVerifiedZeroLoads: reach.runtimeVerifiedZeroLoads,
          failClosedReasons: reach.failClosedReasons || [],
          proofSummary: reach.proofSummary
        },
        rejectedImminentEol: route.rejectedImminentEol
      });
      if (!prevPhase || prevPhase === PHASES.IDLE) {
        transitionPhase(target, f.cveId, PHASES.TRIAGED);
      }
      triaged.push({
        cveId: f.cveId,
        packageKey: f.packageKey,
        installedVersion: f.installedVersion,
        priorityScore: f.priorityScore,
        reachability: reach.status,
        ...route
      });
    }

    printJson({
      ecosystem: det.ecosystem,
      repoUrl: filterRepoUrl,
      repoSummary: repoMap.summary,
      ...(iqSummary ? { iqSummary } : {}),
      ...(sdlcContext.agentFiles.length > 0 ? { sdlcContext } : {}),
      triaged
    });
    return;
  }

  if (cmd === 'impact') {
    const target = path.resolve(opts.target || '.');
    const cveId = String(opts.cve || '').toUpperCase();
    if (!cveId) throw new Error('--cve <CVE-ID> is required');
    const det = await detectAdapter(target);
    const repoMap = buildRepoMap(target, { ecosystem: det.ecosystem });
    const inv = await det.adapter.inventory(target, { skipMavenExec: Boolean(opts['skip-maven']) });
    const persisted = loadState(target)?.cves?.[cveId] || {};
    const finding = normalizeScaInput(
      [{ cveId, packageKey: persisted.packageKey, installedVersion: persisted.installedVersion }],
      { format: 'csv', repoInventory: inv }
    )[0];
    const reach = await det.adapter.reachability(target, finding, { coConsumers: inv.coConsumers });
    const route = classifyTrack(finding, reach, { minEolMonths: loadState(target)?.policy?.minEolMonths ?? 3 });
    finding.targetVersion = persisted.targetVersion || route.targetVersion;

    if (route.track === TRACKS.NO_FIX_REMEDIATION_PLAN) {
      const prop = generateNoFixProposal({ repoDir: target, repoMap, finding, reachability: reach });
      if (loadState(target)?.cves?.[cveId]?.phase === PHASES.TRIAGED) {
        transitionPhase(target, cveId, PHASES.PROPOSAL_READY);
      }
      printJson({ mode: 'NO_FIX_PROPOSAL', markdownPath: prop.markdownPath, jsonPath: prop.jsonPath, recommendedOption: prop.recommendedOption });
    } else {
      const imp = analyzeMajorUpgradeImpact({ repoDir: target, repoMap, finding, reachability: reach });
      if (loadState(target)?.cves?.[cveId]?.phase === PHASES.TRIAGED) {
        transitionPhase(target, cveId, PHASES.IMPACT_ASSESSED, { impactAssessed: true });
      }
      printJson({ mode: 'MAJOR_IMPACT_DEEP_DIVE', ...imp });
    }
    return;
  }

  if (cmd === 'gen-tests') {
    const target = path.resolve(opts.target || '.');
    const cveId = String(opts.cve || '').toUpperCase();
    if (!cveId) throw new Error('--cve <CVE-ID> is required');
    const det = await detectAdapter(target);
    const repoMap = buildRepoMap(target, { ecosystem: det.ecosystem });
    const inv = await det.adapter.inventory(target, { skipMavenExec: true });
    const state = loadState(target);
    const persisted = state?.cves?.[cveId] || {};
    const finding = normalizeScaInput(
      [{ cveId, packageKey: persisted.packageKey, installedVersion: persisted.installedVersion }],
      { format: 'csv', repoInventory: inv }
    )[0];
    const reach = await det.adapter.reachability(target, finding, { coConsumers: inv.coConsumers });
    const route = classifyTrack(finding, reach, { minEolMonths: state?.policy?.minEolMonths ?? 3 });
    const track = persisted.track || route.track;
    finding.targetVersion = persisted.targetVersion || route.targetVersion;

    const plan = generateTestPlan({ repoDir: target, repoMap, ecosystem: det.ecosystem, track, finding });
    if (opts['write-scaffold']) {
      printJson({
        blockedStaticTemplate: true,
        cveId,
        reason:
          'Architecture Principle #10 / P3 / GR-010v2 strictly forbids static test templates (--write-scaffold). Synthesize context-backed tests using an LLM grounded in synthesisContextPath / testBriefPath with mandatory structured developer rationale comments (CVE, Call-Site, Return-Contract, Failure-Mode, Principles, Rationale).',
        planMdPath: plan.planMdPath,
        planJsonPath: plan.planJsonPath,
        synthesisContextPath: plan.synthesisContextPath || null,
        testBriefPath: plan.synthesisBriefMdPath || plan.testBriefPath || null,
        structuredCommentContract: STRUCTURED_TEST_COMMENT_CONTRACT
      });
      process.exitCode = 2;
      return;
    }
    const confidence = evaluateTestConfidence({
      repoDir: target,
      repoMap,
      plan,
      forbidStaticTemplates: true,
      requireStructuredComments: Boolean(opts['require-structured-comments'])
    });
    const qualityAudit = confidence.qualityAudit;
    printJson({
      planMdPath: plan.planMdPath,
      planJsonPath: plan.planJsonPath,
      synthesisContextPath: plan.synthesisContextPath || null,
      testBriefPath: plan.synthesisBriefMdPath || plan.testBriefPath || null,
      mode: plan.mode,
      staticTemplateBlocked: true,
      structuredCommentContract: STRUCTURED_TEST_COMMENT_CONTRACT,
      confidence,
      qualityAudit
    });
    return;
  }

  if (cmd === 'characterize') {
    const target = path.resolve(opts.target || '.');
    const det = await detectAdapter(target);
    const res = await det.adapter.characterize(target, { testClass: opts['test-class'] || null });
    printJson(res);
    if (!res.passed) process.exitCode = 1;
    return;
  }

  if (cmd === 'remediate') {
    const target = path.resolve(opts.target || '.');
    const st = loadState(target);
    const activeCveKey = opts.cve ? String(opts.cve).toUpperCase() : st?.activeCveId || null;
    const cveRec = activeCveKey ? st?.cves?.[activeCveKey] : null;
    if (cveRec && !opts.force) {
      if (cveRec.track === TRACKS.NO_FIX_REMEDIATION_PLAN && !cveRec.humanApprovedPlan) {
        printJson({ applied: false, blocked: true, rule: 'GR-008', reason: `GR-008: ${activeCveKey} requires humanApprovedPlan before remediation.` });
        process.exitCode = 2;
        return;
      }
      if (cveRec.track === TRACKS.MAJOR_UPGRADE_DEEP_DIVE && !cveRec.impactAssessed) {
        printJson({ applied: false, blocked: true, rule: 'GR-007', reason: `GR-007: ${activeCveKey} requires impactAssessed before remediation.` });
        process.exitCode = 2;
        return;
      }
      if (![PHASES.BASELINE_LOCKED, PHASES.REMEDIATED, PHASES.VERIFIED].includes(cveRec.phase)) {
        printJson({ applied: false, blocked: true, rule: 'GR-001', reason: `GR-001: ${activeCveKey} is in phase ${cveRec.phase} (seal baseline first).` });
        process.exitCode = 2;
        return;
      }
    }
    const det = await detectAdapter(target);
    const res = await det.adapter.remediate(target, {
      action: opts.action,
      packageKey: opts.pkg,
      targetVersion: opts.version || null
    });
    printJson(res);
    if (!res.applied) process.exitCode = 1;
    return;
  }

  if (cmd === 'verify') {
    const target = path.resolve(opts.target || '.');
    const det = await detectAdapter(target);
    const t0 = Date.now();
    const res = await det.adapter.verify(target, { verifyExploits: !opts['no-exploits'] });
    const passed = Boolean(res.testsPassed && res.compiled !== false);
    if (loadState(target)) {
      recordBuildVerification(target, {
        attempted: true,
        verified: passed,
        status: passed ? 'BUILD_PASSED' : 'BUILD_FAILED',
        exitCode: passed ? 0 : 1,
        durationMs: Date.now() - t0,
        logPath: res.logPath || null,
        detail: res.summary || null
      });
    }
    printJson(res);
    if (!passed) process.exitCode = 1;
    return;
  }

  if (cmd === 'rescan') {
    const target = path.resolve(opts.target || '.');
    const cveId = String(opts.cve || '').toUpperCase();
    if (!cveId) throw new Error('--cve <CVE-ID> is required');
    const det = await detectAdapter(target);
    const inv = await det.adapter.inventory(target, { skipMavenExec: Boolean(opts['skip-maven']) });
    const persisted = loadState(target)?.cves?.[cveId] || {};
    const finding = normalizeScaInput([{ cveId, packageKey: persisted.packageKey }], { format: 'csv', repoInventory: inv })[0];
    const minFixed = finding.fixedVersions?.length ? [...finding.fixedVersions].sort(compareVersions)[0] : null;
    const cleared =
      !finding.installedVersion || (minFixed ? compareVersions(finding.installedVersion, minFixed) >= 0 : false);
    printJson({
      cveId,
      packageKey: finding.packageKey,
      installedVersion: finding.installedVersion || 'REMOVED',
      minFixedVersion: minFixed,
      cleared,
      coConsumers: inv.coConsumers?.[finding.packageKey] || []
    });
    if (!cleared) process.exitCode = 1;
    return;
  }

  if (cmd === 'vex') {
    const target = path.resolve(opts.target || '.');
    const doc = createOpenVexDocument({
      productPurl: opts.purl,
      cveId: opts.cve,
      status: opts.status || 'not_affected',
      justification: opts.justification || 'vulnerable_code_not_in_execute_path',
      impactStatement: opts.impact || 'Vulnerable symbol is unreachable from application entry points.'
    });
    const outPath = path.join(getStateDir(target), 'evidence', String(opts.cve).toUpperCase(), `${opts.cve}.openvex.json`);
    writeOpenVexFile(outPath, doc);
    printJson({ written: outPath, valid: true });
    return;
  }

  if (cmd === 'evidence') {
    const target = path.resolve(opts.target || '.');
    const cveId = String(opts.cve || '').toUpperCase();
    if (!cveId) throw new Error('--cve <CVE-ID> is required');
    const cveState = loadState(target)?.cves?.[cveId] || {};
    let architecturalImpact = null;
    try {
      const det = await detectAdapter(target);
      const repoMap = buildRepoMap(target, { ecosystem: det.ecosystem });
      const inv = await det.adapter.inventory(target, { skipMavenExec: true });
      const finding = normalizeScaInput(
        [{ cveId, packageKey: cveState.packageKey, installedVersion: cveState.installedVersion }],
        { format: 'csv', repoInventory: inv }
      )[0];
      const slice = queryDependencySlice(repoMap, {
        repoDir: target,
        importPrefixes: finding.importPrefixes || [],
        symbolPatterns: finding.vulnerableSymbols || [],
        maxTokens: 1500
      });
      architecturalImpact = computeArchitecturalImpact({
        repoMap,
        slice,
        reachability: { status: cveState.reachability },
        finding,
        track: cveState.track
      });
    } catch {
      // Fallback to basic summary if repo cannot be indexed
    }
    const out = writeEvidenceBundle(target, cveId, {
      packageKey: cveState.packageKey,
      installedVersion: cveState.installedVersion,
      targetVersion: cveState.targetVersion,
      track: cveState.track,
      status: cveState.phase || 'VERIFIED',
      architecturalImpact,
      summary: opts.summary || 'Verified via polyglot FOSS remediator harness.'
    });
    printJson(out);
    return;
  }

  if (cmd === 'review-report') {
    const target = path.resolve(opts.target || '.');
    const state = loadState(target);
    let blastRadius = null;
    try {
      blastRadius = measureBlastRadius(target, {
        policy: state?.policy || { maxNonTestFiles: 5, maxNetLines: 150 },
        sealedBaselineFiles: state?.sealedBaselineFiles || []
      });
    } catch {
      blastRadius = null;
    }
    const out = writeHumanReviewReport(target, {
      blastRadius,
      buildStatus: opts['build-status'] || null,
      buildDetail: opts['build-detail'] || null,
      testVerificationSummary: opts['test-summary'] || null
    });
    printJson(out);
    return;
  }

  if (cmd === 'diff-golden') {
    const diff = diffGoldenMaster(opts.baseline, opts.candidate);
    printJson(diff);
    if (!diff.matched) process.exitCode = 1;
    return;
  }

  if (cmd === 'check-completion') {
    const target = path.resolve(opts.target || positional[0] || '.');
    const res = evaluateSessionCompletion(target);
    printJson(res);
    if (!res.readyToComplete) process.exitCode = 1;
    return;
  }

  if (cmd === 'daily-run') {
    const catalogPath = opts.catalog || opts.csv || positional[0];
    if (!catalogPath) throw new Error('--catalog <org-repos.csv|json> is required');
    const repoMap = opts['repo-map'] ? JSON.parse(fs.readFileSync(opts['repo-map'], 'utf8')) : {};
    const iqEvalMap = opts['iq-eval-map'] ? JSON.parse(fs.readFileSync(opts['iq-eval-map'], 'utf8')) : {};
    const advisoryMap = opts['advisory-map'] ? JSON.parse(fs.readFileSync(opts['advisory-map'], 'utf8')) : {};
    const nexusVersionMap = opts['nexus-map'] ? JSON.parse(fs.readFileSync(opts['nexus-map'], 'utf8')) : {};
    const confluenceMap = opts['confluence-map'] ? JSON.parse(fs.readFileSync(opts['confluence-map'], 'utf8')) : {};
    const skillDirs = opts['skill-dir']
      ? String(opts['skill-dir']).split(',').map((s) => path.resolve(s.trim())).filter(Boolean)
      : [];
    const res = await runDailyCyberOrgScan({
      catalogPath: path.resolve(catalogPath),
      taskId: opts.task || 'foss-remediation',
      skillDirs,
      dataDir: opts['data-dir'] || opts['out-dir'] || null,
      dbPath: opts['db-path'] || null,
      ontologyDir: opts['ontology-dir'] || null,
      workRoot: opts['work-root'] ? path.resolve(opts['work-root']) : null,
      repoMap,
      iqBaseUrl: opts['iq-url'] || process.env.SONATYPE_IQ_URL || null,
      orgAgentMdPath: opts['org-agent-md'] ? path.resolve(opts['org-agent-md']) : null,
      iqEvalMap,
      maxIqConcurrency: Number(opts['iq-concurrency'] || 12),
      iqRestDiscoveryFirst: !opts['force-live-iq-discovery'],
      iqRestMaxAgeHours: opts['iq-rest-max-age-hours'] != null ? Number(opts['iq-rest-max-age-hours']) : undefined,
      iqRestRequireCommitMatch: Boolean(opts['iq-rest-require-commit-match']),
      advisoryMap,
      allowLiveAdvisory: Boolean(opts['live-advisory']),
      nexusUrl: opts['nexus-url'] || null,
      nexusUrls: opts['nexus-urls'] || process.env.NEXUS_URLS || null,
      nexusVersionMap,
      confluenceMap,
      verifyBuild: !(opts['skip-build-unsafe'] || opts['no-verify-build']),
      enforceCooldown: opts['no-cooldown'] ? false : true,
      parentOnlyStrict: Boolean(opts['parent-only-strict']),
      enableNativeReachability: Boolean(opts['native-reachability']),
      preferMinorOverVex: Boolean(opts['prefer-minor-over-vex']),
      postScanIq: Boolean(opts['post-scan-iq']),
      postScanConcurrency: opts['post-scan-concurrency'] != null && opts['post-scan-concurrency'] !== 'auto' ? Number(opts['post-scan-concurrency']) : null,
      appTimeoutMs: opts['app-timeout-ms'] != null ? Number(opts['app-timeout-ms']) : Number(process.env.FOSS_APP_TIMEOUT_MS || 1_800_000),
      buildTimeoutMs: opts['build-timeout-ms'] != null ? Number(opts['build-timeout-ms']) : null,
      allowAutoCodemod: Boolean(opts['auto-codemod']),
      enableDynamicOodaLoop: Boolean(opts['dynamic-ooda']),
      emitTieredPrPackages: Boolean(opts['emit-tiered-packages'] || opts['emit-tiered-pr']),
      workspaceOutputRoot: opts['workspace-root'] ? path.resolve(opts['workspace-root']) : null,
      compressTieredPackages: !opts['no-compress'],
      removeOriginalAfterCompress: !opts['keep-uncompressed'],
      maxAppRetries: opts['max-app-retries'] != null ? Number(opts['max-app-retries']) : 2,
      // Default --cas-cache + --resume ON for daily runs so unchanged repos skip in <5ms instead of rebuilding all repos!
      resume: !(opts['no-resume'] || opts['force-rebuild']),
      enableCasCache: !(opts['no-cas-cache'] || opts['force-rebuild']),
      maxBisectRounds: opts['max-bisect-rounds'] != null ? Number(opts['max-bisect-rounds']) : undefined,
      maxBisectDurationMs: opts['max-bisect-duration-ms'] != null ? Number(opts['max-bisect-duration-ms']) : undefined,
      evidenceDir: opts['evidence-dir'] ? path.resolve(opts['evidence-dir']) : null,
      notifyWebhookUrl: opts['notify-webhook'] || process.env.FOSS_NOTIFY_WEBHOOK_URL || null,
      notifyFormat: opts['notify-format'] || process.env.FOSS_NOTIFY_FORMAT || 'auto',
      notifyEvents: opts['notify-events'] || process.env.FOSS_NOTIFY_EVENTS || null,
      wakeDir: opts['wake-dir'] ? path.resolve(opts['wake-dir']) : process.env.FOSS_WAKE_DIR || null,
      opencodeServerUrl: opts['opencode-url'] || process.env.OPENCODE_SERVER_URL || null,
      opencodeSessionId: opts['opencode-session'] || opts['session-id'] || process.env.OPENCODE_SESSION_ID || null,
      applyQuickWins: !opts['dry-run'],
      useWorktree: Boolean(opts['use-worktree']),
      mirrorDir: opts['mirror-dir'] ? path.resolve(opts['mirror-dir']) : process.env.FOSS_GIT_MIRROR_DIR || null,
      diskCacheDir: opts['disk-cache-dir'] ? path.resolve(opts['disk-cache-dir']) : process.env.FOSS_DISK_CACHE_DIR || null,
      pruneWorkspaces: Boolean(opts['prune-workspaces']),
      concurrency: opts.concurrency && opts.concurrency !== 'auto' ? Number(opts.concurrency) : 'auto',
      reserveRatio: opts['reserve-ratio'] != null ? Number(opts['reserve-ratio']) : null,
      baseBranch: opts['base-branch'] || 'main',
      snapshotDate: opts.date || new Date().toISOString().slice(0, 10),
      runId: opts['run-id'] || null,
      shard: opts.shard || null,
      workerId: opts['worker-id'] || null,
      distributedWorkStealing: Boolean(opts['dynamic-queue'] || opts['work-stealing-queue'] || opts['worker-id']),
      offline: Boolean(opts.offline),
      showProgress: !opts.quiet,
      heartbeatIntervalMs: opts['no-heartbeat'] ? 0 : opts['heartbeat-ms'] != null ? Number(opts['heartbeat-ms']) : 5000,
      enableWatchdog: !opts['no-watchdog'],
      watchdogOptions: {
        tickIntervalMs: clampWatchdogIntervalMs(opts['watchdog-interval-ms']),
        ...(opts['watchdog-disk-min-mb'] != null ? { diskMinFreeMb: Number(opts['watchdog-disk-min-mb']) } : {})
      }
    });
    printJson({
      runId: res.runId,
      workflowId: res.workflowId,
      snapshotDate: res.snapshotDate,
      prevSnapshotDate: res.prevSnapshotDate,
      taskId: res.taskId,
      equippedSkills: res.equippedSkills,
      warnings: res.warnings,
      resumedSkippedCount: res.resumedSkippedCount || 0,
      casCacheHits: res.casCacheHits || 0,
      deadLetterCount: res.deadLetterCount || 0,
      dlqStats: res.dlqStats || null,
      retryStrategySummary: res.retryStrategySummary || null,
      perRepoEvidenceBundles: res.perRepoEvidenceBundles || [],
      notifierStats: res.notifierStats || null,
      pipelineTelemetry: res.pipelineTelemetry || null,
      iqConcurrencyStats: res.iqConcurrencyStats,
      runLogPath: res.runLogPath,
      summary: res.summary,
      diffSummary: res.diffSummary,
      paths: res.paths
    });
    return;
  }

  if (cmd === 'query') {
    const action = opts.action || positional[0] || 'latest-by-app';
    if (action === 'list-tasks') {
      printJson({ tasks: listCyberTasks() });
      return;
    }
    const storeDir = opts.store || opts['data-dir'] ? path.resolve(opts.store || opts['data-dir']) : null;
    const explicitDbPath = opts['db-path'] ? path.resolve(opts['db-path']) : null;
    const explicitOntDir = opts['ontology-dir'] ? path.resolve(opts['ontology-dir']) : null;
    const ledger = openCyberLedger(storeDir, { readonly: true, dbPath: explicitDbPath, ontologyDir: explicitOntDir });
    try {
      const taskType = opts.task || 'foss-remediation';
      if (action === 'latest-by-app') {
        printJson(
          ledger.queryLatestByApp({
            taskType,
            applicationId: opts['app-id'] || opts.app || null,
            orgUnit: opts['org-unit'] || null,
            minSeverity: opts['min-severity'] || null,
            onlyOpen: Boolean(opts['only-open'])
          })
        );
        return;
      }
      if (action === 'app-breakdown' || action === 'breakdown') {
        const res = ledger.queryAppVulnerabilityBreakdown({
          snapshotDate: opts.date || null,
          taskType,
          applicationId: opts['app-id'] || opts.app || positional[1] || null,
          orgUnit: opts['org-unit'] || null,
          ecosystem: opts.ecosystem || null,
          minSeverity: opts['min-severity'] || null,
          onlyOpen: Boolean(opts['only-open']),
          includeFindings: !opts['summary-only']
        });
        const fmt = String(opts.format || 'json').toLowerCase();
        if (fmt === 'markdown' || fmt === 'md') {
          process.stdout.write(renderAppVulnerabilityBreakdownMarkdown(res));
        } else {
          printJson(res);
        }
        return;
      }
      if (action === 'daily-diff') {
        printJson(
          ledger.queryDailyDiff({
            snapshotDate: opts.date || null,
            compareDate: opts['compare-date'] || null,
            taskType,
            applicationId: opts['app-id'] || opts.app || null,
            diffType: opts['diff-type'] || null
          })
        );
        return;
      }
      if (action === 'trend') {
        printJson(
          ledger.queryTrend({
            taskType,
            applicationId: opts['app-id'] || opts.app || null,
            orgUnit: opts['org-unit'] || null,
            days: Number(opts.days || 30)
          })
        );
        return;
      }
      if (action === 'search-cve') {
        printJson(
          ledger.searchFindingAcrossOrg({
            findingId: opts.cve || opts.finding || positional[1],
            snapshotDate: opts.date || null,
            taskType,
            onlyOpen: !opts['include-cleared']
          })
        );
        return;
      }
      if (action === 'value-streams') {
        const res = ledger.queryValueStreamStatus({
          snapshotDate: opts.date || null,
          taskType
        });
        printJson(res);
        return;
      }
      if (action === 'ontology-schema') {
        printJson(ledger.queryOntologySchema());
        return;
      }
      if (action === 'ontology-validate') {
        printJson(
          ledger.validateOntology({
            snapshotDate: opts.date || null,
            jurisdiction: opts.jurisdiction || 'HK-HKMA'
          })
        );
        return;
      }
      if (action === 'bom-leverage') {
        printJson(ledger.queryBomLeverage({ limit: Number(opts.limit || 20) }));
        return;
      }
      if (action === 'parent-bom-leverage') {
        printJson(ledger.queryParentBomLeverage({ snapshotDate: opts.date || null, runId: opts['run-id'] || null }));
        return;
      }
      if (action === 'blast-graph') {
        printJson(
          ledger.queryBlastGraph({
            findingId: opts.cve || opts.finding || null,
            packageKey: opts.pkg || opts.package || null,
            maxDepth: Number(opts['max-depth'] || 6)
          })
        );
        return;
      }
      if (action === 'toxic-combos') {
        printJson(ledger.queryToxicCombos({ snapshotDate: opts.date || null }));
        return;
      }
      if (action === 'regulatory-posture') {
        printJson(
          ledger.queryRegulatoryPosture({
            jurisdiction: opts.jurisdiction || 'HK-HKMA',
            snapshotDate: opts.date || null
          })
        );
        return;
      }
      if (action === 'search-knowledge') {
        printJson(
          ledger.searchKnowledge({
            query: opts.q || opts.query || positional[1] || '',
            docType: opts['doc-type'] || null,
            ecosystem: opts.ecosystem || null,
            jurisdiction: opts.jurisdiction || null,
            limit: Number(opts.limit || 10)
          })
        );
        return;
      }
      if (action === 'canary-plan') {
        printJson(
          ledger.queryCanaryPlan({
            snapshotDate: opts.date || null,
            onlyTrack: opts.track || null
          })
        );
        return;
      }
      if (action === 'endpoint-exposure') {
        printJson(
          ledger.queryEndpointExposure({
            findingId: opts.cve || opts.finding || null,
            packageKey: opts.pkg || opts.package || null
          })
        );
        return;
      }
      if (action === 'simulate-upgrade') {
        printJson(
          ledger.simulateUpgrade({
            packageKey: opts.pkg || opts.package || positional[1],
            targetVersion: opts.to || opts.version || null,
            snapshotDate: opts.date || null,
            jurisdiction: opts.jurisdiction || 'HK-HKMA'
          })
        );
        return;
      }
      if (action === 'repo-bundles') {
        printJson(
          ledger.queryRepoBundles({
            snapshotDate: opts.date || null,
            taskType,
            repoSlug: opts['repo-slug'] || opts.slug || null,
            gitRepoUrl: opts.repo || opts['repo-url'] || null
          })
        );
        return;
      }
      if (action === 'dlq-list') {
        printJson({
          items: ledger.listDeadLetters({
            status: opts.status || 'PENDING_TRIAGE',
            taskType,
            snapshotDate: opts.date || null,
            failurePattern: opts.pattern || null,
            applicationId: opts['app-id'] || opts.app || null
          })
        });
        return;
      }
      if (action === 'dlq-stats') {
        printJson(ledger.getDeadLetterStats({ taskType }));
        return;
      }
      if (action === 'executive-kpis') {
        const res = ledger.queryExecutiveKpis({
          snapshotDate: opts.date || null,
          taskType,
          developersCount: opts.devs != null ? Number(opts.devs) : opts['developers'] != null ? Number(opts['developers']) : null,
          effectiveHoursPerDay: opts['hours-per-day'] != null ? Number(opts['hours-per-day']) : 5.0
        });
        if (String(opts.format || '').toLowerCase() === 'markdown') {
          process.stdout.write(renderExecutiveKpiMarkdown(res));
        } else {
          printJson(res);
        }
        return;
      }
      if (action === 'workflow-status') {
        printJson(ledger.getWorkflowStatus(opts.id || opts['workflow-id'] || null) || { workflows: ledger.listWorkflows({ taskType }) });
        return;
      }
      if (action === 'agent-context') {
        printJson(
          ledger.getAgentSemanticContext({
            role: opts.role || 'architect',
            applicationId: opts['app-id'] || opts.app || null,
            cveId: opts.cve || null,
            limit: Number(opts.limit || 25)
          })
        );
        return;
      }
      if (action === 'method-exposure') {
        printJson(
          ledger.getOrgLibraryMethodExposure({
            packageKey: opts.pkg || opts.package || null,
            libraryMethod: opts.method || opts['library-method'] || null,
            limit: Number(opts.limit || 50)
          })
        );
        return;
      }
      if (action === 'analysis-search') {
        printJson(
          ledger.searchAnalysisFts({
            query: opts.q || opts.query || positional[1] || '',
            entityType: opts['entity-type'] || null,
            limit: Number(opts.limit || 15)
          })
        );
        return;
      }
      if (action === 'pass-history') {
        printJson(
          ledger.getRemediationPassHistory({
            applicationId: opts['app-id'] || opts.app || null,
            analysisId: opts['analysis-id'] || null,
            limit: Number(opts.limit || 30)
          })
        );
        return;
      }
      throw new Error(`Unknown query action: ${action}`);
    } finally {
      ledger.close();
    }
  }

  if (cmd === 'code-graph') {
    const targetDir = path.resolve(opts.target || '.');
    const det = await detectAdapter(targetDir);
    if (opts.symbol || opts.q) {
      printJson(queryCodeGraphBySymbol(targetDir, { query: opts.symbol || opts.q, ecosystem: det.ecosystem, limit: Number(opts.limit || 12) }));
      return;
    }
    if (opts.pkg || opts.cve) {
      let importPrefixes = opts['import-prefix'] ? String(opts['import-prefix']).split(',') : [];
      let symbolPatterns = [];
      let packageKey = opts.pkg || null;
      if (opts.cve) {
        const enriched = normalizeScaInput([{ cveId: opts.cve, packageKey }], { format: 'csv' })[0];
        if (!importPrefixes.length) importPrefixes = enriched.importPrefixes || [];
        symbolPatterns = enriched.vulnerableSymbols || [];
        if (!packageKey) packageKey = enriched.packageKey || null;
      }
      printJson(
        queryMethodParamContext(targetDir, {
          packageKey,
          importPrefixes,
          symbolPatterns,
          cveId: opts.cve || null,
          ecosystem: det.ecosystem,
          maxTokens: Number(opts['max-tokens'] || 2800)
        })
      );
      return;
    }
    printJson(buildCodeGraphSqlite(targetDir, { ecosystem: det.ecosystem, profile: det.profile }));
    return;
  }

  if (cmd === 'ontology') {
    const sub = opts.action || positional[0] || 'schema';
    const storeDir = opts.store || opts['data-dir'] ? path.resolve(opts.store || opts['data-dir']) : null;
    const explicitDbPath = opts['db-path'] ? path.resolve(opts['db-path']) : null;
    const explicitOntDir = opts['ontology-dir'] ? path.resolve(opts['ontology-dir']) : null;
    const readonly = sub === 'schema' || sub === 'validate';
    const ledger = openCyberLedger(storeDir, { readonly, dbPath: explicitDbPath, ontologyDir: explicitOntDir });
    try {
      if (sub === 'schema') {
        printJson(ledger.queryOntologySchema());
        return;
      }
      if (sub === 'validate') {
        printJson(ledger.validateOntology({ snapshotDate: opts.date || null, jurisdiction: opts.jurisdiction || 'HK-HKMA' }));
        return;
      }
      if (sub === 'bootstrap') {
        const splitCsv = (v) => (v ? String(v).split(',').map((s) => s.trim()).filter(Boolean) : []);
        const confluenceMap = opts['confluence-map'] ? JSON.parse(fs.readFileSync(path.resolve(opts['confluence-map']), 'utf8')) : {};
        const llmCandidates = opts['llm-candidates'] ? JSON.parse(fs.readFileSync(path.resolve(opts['llm-candidates']), 'utf8')) : null;
        const res = await runOntologyBootstrap({
          ledger,
          ontologyDir: ledger.ontologyDir,
          agentMdPath: opts['agent-md'] ? path.resolve(opts['agent-md']) : null,
          repoDir: opts.target ? path.resolve(opts.target) : null,
          seedUrls: splitCsv(opts['seed-url'] || opts['seed-urls']),
          seedPageIds: splitCsv(opts['page-id'] || opts['page-ids']),
          allowedSpaces: splitCsv(opts.space || opts.spaces),
          region: opts.region || null,
          activePacks: opts.packs ? splitCsv(opts.packs) : null,
          ontologyVersion: opts.version || null,
          confluenceMcpCmd: opts['confluence-mcp-cmd'] || process.env.CONFLUENCE_MCP_CMD || null,
          confluenceMap,
          llmCandidates,
          autoCertify: Boolean(opts['auto-certify']),
          certifiedBy: opts['certified-by'] || 'automated-scoped-bootstrap'
        });
        printJson(res);
        return;
      }
      if (sub === 'certify') {
        const res = certifyOntologyDraft({
          ledger,
          ontologyDir: ledger.ontologyDir,
          draftPath: opts.draft ? path.resolve(opts.draft) : null,
          certifiedBy: opts['certified-by'] || 'architect',
          gitCommit: opts['git-commit'] || null
        });
        printJson(res);
        return;
      }
      if (sub === 'check-drift') {
        const confluenceMap = opts['confluence-map'] ? JSON.parse(fs.readFileSync(path.resolve(opts['confluence-map']), 'utf8')) : {};
        const res = await checkOntologyDrift({
          ledger,
          ontologyDir: ledger.ontologyDir,
          confluenceMcpCmd: opts['confluence-mcp-cmd'] || process.env.CONFLUENCE_MCP_CMD || null,
          confluenceMap
        });
        printJson(res);
        return;
      }
      throw new Error(`Unknown ontology subcommand: ${sub}`);
    } finally {
      ledger.close();
    }
  }

  if (cmd === 'dlq') {
    const sub = opts.action || positional[0] || 'list';
    const storeDir = opts.store || opts['data-dir'] ? path.resolve(opts.store || opts['data-dir']) : null;
    const explicitDbPath = opts['db-path'] ? path.resolve(opts['db-path']) : null;
    const explicitOntDir = opts['ontology-dir'] ? path.resolve(opts['ontology-dir']) : null;
    const taskType = opts.task || 'foss-remediation';

    if (sub === 'redrive') {
      const repoMap = opts['repo-map'] ? JSON.parse(fs.readFileSync(path.resolve(opts['repo-map']), 'utf8')) : {};
      const iqEvalMap = opts['iq-eval-map'] ? JSON.parse(fs.readFileSync(path.resolve(opts['iq-eval-map']), 'utf8')) : {};
      const ids = opts.ids
        ? String(opts.ids).split(',').map((s) => s.trim()).filter(Boolean)
        : opts.id
          ? [String(opts.id)]
          : null;
      const res = await redriveDeadLetters({
        dataDir: storeDir,
        dbPath: explicitDbPath,
        ontologyDir: explicitOntDir,
        taskId: taskType,
        dlqIds: ids,
        failurePattern: opts.pattern || null,
        catalogPath: opts.catalog ? path.resolve(opts.catalog) : null,
        repoMap,
        iqEvalMap,
        offline: Boolean(opts.offline),
        verifyBuild: !(opts['skip-build-unsafe'] || opts['no-verify-build']),
        showProgress: !opts.quiet,
        wakeDir: opts['wake-dir'] ? path.resolve(opts['wake-dir']) : process.env.FOSS_WAKE_DIR || null,
        opencodeServerUrl: opts['opencode-url'] || process.env.OPENCODE_SERVER_URL || null,
        opencodeSessionId: opts['opencode-session'] || opts['session-id'] || process.env.OPENCODE_SESSION_ID || null
      });
      printJson(res);
      return;
    }

    const readonly = sub === 'list' || sub === 'inspect' || sub === 'stats' || sub === 'triage-clusters';
    const ledger = openCyberLedger(storeDir, { readonly, dbPath: explicitDbPath, ontologyDir: explicitOntDir });
    try {
      if (sub === 'triage-clusters') {
        printJson({
          clusters: ledger.getDlqClusterTriagePackets({
            status: opts.status || 'PENDING_TRIAGE',
            taskType,
            maxClusters: Number(opts.limit || 10)
          })
        });
        return;
      }
      if (sub === 'list') {
        printJson({
          items: ledger.listDeadLetters({
            status: opts.status || 'PENDING_TRIAGE',
            taskType,
            snapshotDate: opts.date || null,
            failurePattern: opts.pattern || null,
            applicationId: opts['app-id'] || opts.app || null
          })
        });
        return;
      }
      if (sub === 'inspect') {
        const id = opts.id || positional[1];
        if (!id) throw new Error('--id <dlqId|applicationId> is required');
        printJson(ledger.inspectDeadLetter(id) || { found: false, id });
        return;
      }
      if (sub === 'stats') {
        printJson(ledger.getDeadLetterStats({ taskType }));
        return;
      }
      if (sub === 'resolve') {
        const id = opts.id || positional[1];
        if (!id) throw new Error('--id <dlqId|applicationId> is required');
        printJson(ledger.resolveDeadLetter(id, { note: opts.note || 'Resolved via CLI' }));
        return;
      }
      if (sub === 'dismiss') {
        const id = opts.id || positional[1];
        if (!id) throw new Error('--id <dlqId|applicationId> is required');
        printJson(ledger.dismissDeadLetter(id, { note: opts.note || 'Dismissed via CLI' }));
        return;
      }
      throw new Error(`Unknown dlq subcommand: ${sub}`);
    } finally {
      ledger.close();
    }
  }

  if (cmd === 'workflow') {
    const sub = opts.action || positional[0] || 'list';
    const storeDir = opts.store || opts['data-dir'] ? path.resolve(opts.store || opts['data-dir']) : null;
    const explicitDbPath = opts['db-path'] ? path.resolve(opts['db-path']) : null;
    const ledger = openCyberLedger(storeDir, { readonly: true, dbPath: explicitDbPath });
    try {
      if (sub === 'list') {
        printJson({
          workflows: ledger.listWorkflows({
            taskType: opts.task || null,
            status: opts.status || null,
            limit: Number(opts.limit || 20)
          })
        });
        return;
      }
      if (sub === 'status') {
        printJson(ledger.getWorkflowStatus(opts.id || positional[1] || null) || { found: false });
        return;
      }
      throw new Error(`Unknown workflow subcommand: ${sub}`);
    } finally {
      ledger.close();
    }
  }

  if (cmd === 'wakeup') {
    const sub = opts.action || positional[0] || 'pending';
    const wakeDir = resolveWakeBusDir({
      wakeDir: opts['wake-dir'] ? path.resolve(opts['wake-dir']) : null,
      workspaceDir: opts.target ? path.resolve(opts.target) : process.cwd()
    });
    const opencodeServerUrl = opts['opencode-url'] || process.env.OPENCODE_SERVER_URL || null;
    const sessionId = opts['session-id'] || opts['opencode-session'] || process.env.OPENCODE_SESSION_ID || null;

    if (sub === 'emit') {
      const summary = opts.summary || positional[1];
      if (!summary) throw new Error('--summary "<message>" is required');
      const res = await emitWakeUpEvent({
        wakeDir,
        eventType: opts.type || 'AGENT_PICKUP_READY',
        priority: opts.priority || 'HIGH',
        targetSessionId: sessionId,
        applicationId: opts['app-id'] || opts.app || null,
        failurePattern: opts.pattern || null,
        summary,
        suggestedAction: opts['suggested-action'] || null,
        actionPrompt: opts.prompt || null,
        dedupKey: opts['dedup-key'] || null,
        opencodeServerUrl
      });
      printJson(res);
      return;
    }
    if (sub === 'pending') {
      const pending = readPendingWakeQueue(wakeDir, { targetSessionId: sessionId });
      printJson({ wakeDir, count: pending.length, events: pending });
      return;
    }
    if (sub === 'ack') {
      const ids = String(opts.ids || opts.id || positional[1] || '')
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const cursor = ackWakeQueueEvents(wakeDir, ids);
      printJson({ wakeDir, ackedCount: ids.length, cursor });
      return;
    }
    if (sub === 'push') {
      if (!opencodeServerUrl) throw new Error('--opencode-url <http://127.0.0.1:4096> (or OPENCODE_SERVER_URL) is required');
      const pending = readPendingWakeQueue(wakeDir, { targetSessionId: sessionId });
      if (pending.length === 0) {
        printJson({ wakeDir, delivered: false, reason: 'no-pending-events', count: 0 });
        return;
      }
      const prompt = formatCoalescedWakePrompt(pending);
      const delivery = await pushWakeUpViaOpenCodeHttp({ serverUrl: opencodeServerUrl, sessionId, prompt });
      if (delivery.delivered) {
        ackWakeQueueEvents(wakeDir, pending, { ackedBy: delivery.transport });
      }
      printJson({ wakeDir, count: pending.length, ...delivery });
      return;
    }
    if (sub === 'watch') {
      if (!opencodeServerUrl) throw new Error('--opencode-url <http://127.0.0.1:4096> (or OPENCODE_SERVER_URL) is required');
      const controller = createOpenCodeV1WakeController({
        wakeDir,
        opencodeServerUrl,
        sweepIntervalMs: Number(opts['interval-ms'] || 1500),
        onWakeDelivered: (info) => {
          process.stderr.write(`[foss-wakeup] Delivered ${info.events.length} event(s) to OpenCode session ${info.sessionId} via ${info.transport}\n`);
        }
      });
      if (sessionId) controller.registerSession(sessionId, 'IDLE');
      process.stderr.write(`[foss-wakeup] Watching ${wakeDir} -> OpenCode v1.19.x server ${opencodeServerUrl} (Ctrl+C to stop)\n`);
      await controller.flushNow();
      await new Promise((resolve) => {
        process.on('SIGINT', () => {
          controller.dispose();
          resolve();
        });
        process.on('SIGTERM', () => {
          controller.dispose();
          resolve();
        });
      });
      return;
    }
    throw new Error(`Unknown wakeup subcommand: ${sub}`);
  }

  if (cmd === 'single-run') {
    const target = path.resolve(opts.target || positional[0] || '.');
    const iqReportMap = opts['iq-map'] ? JSON.parse(fs.readFileSync(path.resolve(opts['iq-map']), 'utf8')) : {};
    const advisoryMap = opts['advisory-map'] ? JSON.parse(fs.readFileSync(path.resolve(opts['advisory-map']), 'utf8')) : {};
    const nexusVersionMap = opts['nexus-map'] ? JSON.parse(fs.readFileSync(path.resolve(opts['nexus-map']), 'utf8')) : {};
    const out = await runSingleRepoDeterministicPipeline({
      repoDir: target,
      branch: opts['base-branch'] || 'main',
      csvPath: opts.csv ? path.resolve(opts.csv) : null,
      verifyBuild: !opts['no-verify-build'],
      applyQuickWins: !opts['dry-run'],
      allowAutoCodemod: Boolean(opts['auto-codemod']),
      allowLiveAdvisory: Boolean(opts['live-advisory']),
      offline: Boolean(opts.offline),
      enableDynamicOodaLoop: Boolean(opts['dynamic-ooda']),
      buildTimeoutMs: opts['build-timeout-ms'] != null ? Number(opts['build-timeout-ms']) : null,
      enforceCooldown: opts['no-cooldown'] ? false : true,
      parentOnlyStrict: Boolean(opts['parent-only-strict']),
      emitTieredPrPackages: Boolean(opts['emit-tiered-packages'] || opts['emit-tiered-pr']),
      workspaceOutputRoot: opts['workspace-root'] ? path.resolve(opts['workspace-root']) : null,
      compressTieredPackages: !opts['no-compress'],
      removeOriginalAfterCompress: !opts['keep-uncompressed'],
      iqReportMap,
      iqBaseUrl: opts['iq-url'] || process.env.SONATYPE_IQ_URL || null,
      advisoryMap,
      nexusVersionMap,
      nexusUrl: opts['nexus-url'] || null,
      nexusUrls: opts['nexus-urls'] || process.env.NEXUS_URLS || null,
      minEolMonths: Number(opts['min-eol-months'] || 3)
    });
    printJson(out);
    return;
  }

  if (cmd === 'codemod') {
    const target = path.resolve(opts.target || positional[0] || '.');
    const dryRun = Boolean(opts['dry-run']);
    const st = loadState(target);
    const cveKey = opts.cve ? String(opts.cve).toUpperCase() : st?.activeCveId || null;
    const cveRec = cveKey ? st?.cves?.[cveKey] : null;
    if (!dryRun && cveRec && !opts.force && ![PHASES.BASELINE_LOCKED, PHASES.REMEDIATED, PHASES.VERIFIED].includes(cveRec.phase)) {
      printJson({ applied: false, blocked: true, rule: 'GR-001', reason: `GR-001: ${cveKey} baseline must be sealed before applying live codemod.` });
      process.exitCode = 2;
      return;
    }
    const det = await detectAdapter(target);
    const storeDir = opts.store || opts['data-dir'] ? path.resolve(opts.store || opts['data-dir']) : null;
    const explicitDbPath = opts['db-path'] ? path.resolve(opts['db-path']) : null;
    const cmLedger = storeDir || explicitDbPath ? openCyberLedger(storeDir, { readonly: true, dbPath: explicitDbPath }) : null;
    try {
      const out = await executeDeterministicCodemod({
        repoDir: target,
        ecosystem: opts.ecosystem || det.ecosystem,
        packageKey: opts.pkg || opts.package,
        installedVersion: opts.from || opts.installed,
        targetVersion: opts.to || opts.targetVersion,
        cveId: opts.cve || null,
        dryRun,
        playbookDir: opts['playbook-dir'] ? path.resolve(opts['playbook-dir']) : null,
        ledger: cmLedger
      });
      printJson(out);
    } finally {
      cmLedger?.close?.();
    }
    return;
  }

  if (cmd === 'test-audit') {
    const target = path.resolve(opts.target || positional[0] || '.');
    const det = await detectAdapter(target);
    const repoMap = buildRepoMap(target, { ecosystem: det.ecosystem, profile: det.profile });
    const cveId = opts.cve ? String(opts.cve).toUpperCase() : null;
    let plan = null;
    if (cveId) {
      const planPath = path.join(getStateDir(target), 'evidence', cveId, 'test-plan.json');
      if (fs.existsSync(planPath)) plan = JSON.parse(fs.readFileSync(planPath, 'utf8'));
    }
    if (plan) {
      const scoped = evaluateTestConfidence({
        repoDir: target,
        repoMap,
        plan,
        forbidStaticTemplates: true,
        requireStructuredComments: Boolean(opts['require-structured-comments'])
      });
      printJson(scoped.qualityAudit);
      return;
    }
    printJson(
      auditTestSuiteQuality({
        repoDir: target,
        repoMap,
        plan,
        forbidStaticTemplates: true,
        requireStructuredComments: Boolean(opts['require-structured-comments'])
      })
    );
    return;
  }

  if (cmd === 'test-context' || cmd === 'reachability-packet' || cmd === 'track-e-blueprint') {
    const target = path.resolve(opts.target || positional[0] || '.');
    const cveId = String(opts.cve || '').toUpperCase();
    if (!cveId) throw new Error('--cve <CVE-ID> is required');
    const det = await detectAdapter(target);
    const repoMap = buildRepoMap(target, { ecosystem: det.ecosystem, profile: det.profile });
    const inv = await det.adapter.inventory(target, { skipMavenExec: true });
    const state = loadState(target);
    const persisted = state?.cves?.[cveId] || {};
    const finding = normalizeScaInput(
      [{ cveId, packageKey: opts.pkg || persisted.packageKey, installedVersion: persisted.installedVersion }],
      { format: 'csv', repoInventory: inv, overlayDir: getStateDir(target) }
    )[0];
    const reach = await det.adapter.reachability(target, finding, { coConsumers: inv.coConsumers });
    const route = classifyTrack(finding, reach, { minEolMonths: state?.policy?.minEolMonths ?? 3 });
    finding.targetVersion = persisted.targetVersion || route.targetVersion;
    if (cmd === 'reachability-packet') {
      printJson(buildReachabilityTriagePacket({ repoDir: target, repoMap, ecosystem: det.ecosystem, finding, reachability: reach }));
      return;
    }
    if (cmd === 'track-e-blueprint') {
      printJson(buildTrackEBlueprintPacket({ repoDir: target, repoMap, ecosystem: det.ecosystem, finding, reachability: reach }));
      return;
    }
    const plan = generateTestPlan({ repoDir: target, repoMap, ecosystem: det.ecosystem, track: persisted.track || route.track, finding });
    printJson({ cveId, synthesisContextPath: plan.synthesisContextPath, synthesisContext: plan.synthesisContext });
    return;
  }

  if (cmd === 'ci-gate') {
    const target = path.resolve(opts.target || positional[0] || '.');
    let ledger = null;
    if (opts['db-path'] || opts['data-dir']) {
      ledger = openCyberLedger(opts['data-dir'] ? path.resolve(opts['data-dir']) : null, {
        dbPath: opts['db-path'] ? path.resolve(opts['db-path']) : null
      });
    }
    try {
      const gate = await evaluateCiBehavioralGate({
        repoDir: target,
        cveIds: opts.cve ? String(opts.cve).split(',').map((s) => s.trim()).filter(Boolean) : null,
        minConfidence: Number(opts['min-confidence'] || 80),
        runBuildCheck: Boolean(opts['run-build']),
        runExploitProof: opts['no-exploit-proof'] ? false : true,
        runMutationCheck: Boolean(opts['run-mutation']),
        requireGoldenMasterForMajor: Boolean(opts['require-golden-master']),
        requireStructuredComments: Boolean(opts['require-structured-comments']),
        forbidStaticTemplates: true,
        requireExploitProofForHighRisk: opts['allow-missing-exploit-proof'] ? false : true,
        requireMutationKillForHighRisk: opts['allow-missing-mutation'] ? false : true,
        coveragePath: opts.coverage || null,
        ledger
      });
      printJson(gate);
      if (!gate.passed) {
        process.exitCode = gate.exitCode || 2;
      }
    } finally {
      ledger?.close?.();
    }
    return;
  }

  if (cmd === 'golden-diff-triage') {
    const target = path.resolve(opts.target || positional[0] || '.');
    const basePath = path.resolve(target, opts.baseline || '.foss-remediator/golden-master/baseline.json');
    const candPath = path.resolve(target, opts.candidate || '.foss-remediator/golden-master/candidate.json');
    const state = loadState(target);
    const cveId = opts.cve ? String(opts.cve).toUpperCase() : state?.activeCveId || null;
    const persisted = cveId ? state?.cves?.[cveId] || {} : {};
    printJson(
      await triageGoldenMasterDiff({
        baselinePath: basePath,
        candidatePath: candPath,
        cveId,
        packageKey: persisted.packageKey || null,
        installedVersion: persisted.installedVersion || null,
        targetVersion: persisted.targetVersion || null,
        repoDir: target
      })
    );
    return;
  }

  if (cmd === 'distill-codemod') {
    const payloadPath = opts.payload || positional[0];
    if (!payloadPath) throw new Error('--payload <json-file> is required');
    const payload = JSON.parse(fs.readFileSync(path.resolve(payloadPath), 'utf8'));
    const storeDir = opts.store || opts['data-dir'] ? path.resolve(opts.store || opts['data-dir']) : null;
    const explicitDbPath = opts['db-path'] ? path.resolve(opts['db-path']) : null;
    const ledger = storeDir || explicitDbPath ? openCyberLedger(storeDir, { readonly: false, dbPath: explicitDbPath }) : null;
    try {
      printJson(await verifyAndDistillCodemod({ ...payload, ledger }));
    } finally {
      ledger?.close?.();
    }
    return;
  }

  if (cmd === 'draft-brief') {
    const briefType = String(opts.type || positional[0] || 'SERVICENOW_CHG').toUpperCase();
    const groundTruth = opts.evidence ? JSON.parse(fs.readFileSync(path.resolve(opts.evidence), 'utf8')) : {};
    printJson(await draftGroundedGovernanceBrief({ briefType, groundTruth, audience: opts.audience || 'CAB / AppSec / Engineering' }));
    return;
  }

  if (cmd === 'watchdog-inbox') {
    const sub = opts.action || positional[0] || 'list';
    const storeDir = opts.store || opts['data-dir'] ? path.resolve(opts.store || opts['data-dir']) : null;
    const explicitDbPath = opts['db-path'] ? path.resolve(opts['db-path']) : null;
    const ledger = openCyberLedger(storeDir, { readonly: sub === 'list', dbPath: explicitDbPath });
    try {
      if (sub === 'list') {
        printJson({ items: ledger.listWatchdogInbox({ runId: opts['run-id'] || null, status: opts.status || null }) });
        return;
      }
      if (sub === 'enqueue') {
        const payload = opts.payload ? JSON.parse(fs.readFileSync(path.resolve(opts.payload), 'utf8')) : {};
        printJson(ledger.enqueueWatchdogControlPatch({ runId: opts['run-id'] || payload.runId || 'default', ...payload }));
        return;
      }
      throw new Error(`Unknown watchdog-inbox subcommand: ${sub}`);
    } finally {
      ledger.close();
    }
  }

  if (cmd === 'pr-triage') {
    const payloadPath = opts.payload || positional[0];
    if (!payloadPath) throw new Error('--payload <json-file> is required');
    const payload = JSON.parse(fs.readFileSync(path.resolve(payloadPath), 'utf8'));
    const storeDir = opts.store || opts['data-dir'] ? path.resolve(opts.store || opts['data-dir']) : null;
    const explicitDbPath = opts['db-path'] ? path.resolve(opts['db-path']) : null;
    const ledger = storeDir || explicitDbPath ? openCyberLedger(storeDir, { readonly: false, dbPath: explicitDbPath }) : null;
    try {
      printJson(await classifyAndPlanPrReviewThreads({ ...payload, ledger }));
    } finally {
      ledger?.close?.();
    }
    return;
  }

  if (cmd === 'ssvc') {
    if (opts.input) {
      const payload = JSON.parse(fs.readFileSync(path.resolve(opts.input), 'utf8'));
      const findings = Array.isArray(payload) ? payload : payload.findings || [payload];
      printJson(
        prioritizePortfolioWithSsvc(findings, {
          appTier: opts.tier != null ? Number(opts.tier) : payload.appTier ?? 2,
          hasPublicEndpoint: Boolean(opts.public || payload.hasPublicEndpoint)
        })
      );
      return;
    }
    printJson(
      evaluateCisaSsvcDecision({
        kev: Boolean(opts.kev),
        epss: opts.epss != null ? Number(opts.epss) : null,
        cvss: opts.cvss != null ? Number(opts.cvss) : null,
        severity: opts.severity || null,
        cweId: opts.cwe || null,
        reachability: opts.reachability || null,
        hasPublicEndpoint: Boolean(opts.public),
        appTier: opts.tier != null ? Number(opts.tier) : 2
      })
    );
    return;
  }

  if (cmd === 'abi-diff') {
    const oldFile = opts.old || positional[0];
    const newFile = opts.new || positional[1];
    if (!oldFile || !newFile) throw new Error('--old <file-or-jar> and --new <file-or-jar> are required');
    const eco = String(opts.ecosystem || 'java-maven').toLowerCase();
    const parseInput = async (filePath) => {
      const abs = path.resolve(filePath);
      if (abs.endsWith('.jar')) return await extractJarSignaturesViaJavap(abs);
      const raw = fs.readFileSync(abs, 'utf8');
      if (abs.endsWith('.d.ts') || eco.startsWith('node')) return parseDtsApiSignatures(raw);
      if (abs.endsWith('.py') || abs.endsWith('.pyi') || eco.startsWith('python')) return parsePythonApiSignatures(raw);
      return parseJavapPublicOutput(raw);
    };
    const oldApi = await parseInput(oldFile);
    const newApi = await parseInput(newFile);
    const diff = diffPublicApiSignatures(oldApi, newApi);
    let impact = null;
    if (opts['call-sites']) {
      const sites = JSON.parse(fs.readFileSync(path.resolve(opts['call-sites']), 'utf8'));
      impact = intersectAbiDiffWithCodeGraph(diff, Array.isArray(sites) ? sites : sites.callSites || []);
    }
    printJson({ diff, impact });
    return;
  }

  if (cmd === 'attest') {
    const inputObj = opts.input ? JSON.parse(fs.readFileSync(path.resolve(opts.input), 'utf8')) : {};
    if (opts.verify) {
      const envObj = JSON.parse(fs.readFileSync(path.resolve(opts.verify), 'utf8'));
      const pubKeyPem = opts['public-key'] ? fs.readFileSync(path.resolve(opts['public-key']), 'utf8') : null;
      printJson(verifyDsseAttestation(envObj, { publicKeyPem: pubKeyPem, hmacSecret: opts['hmac-secret'] || null }));
      return;
    }
    const cdx = buildCycloneDx16WithCdxaAndVex({
      appName: opts.app || inputObj.appName || 'unknown-app',
      appVersion: opts.version || inputObj.appVersion || '1.0.0',
      gitRepoUrl: inputObj.gitRepoUrl || null,
      commitSha: opts.commit || inputObj.commitSha || null,
      components: inputObj.components || [],
      findings: inputObj.findings || [],
      vexStatements: inputObj.vexStatements || [],
      buildVerified: Boolean(inputObj.buildVerified ?? opts['build-verified']),
      iqReportUrl: inputObj.iqReportUrl || null
    });
    if (opts['cdx-out']) {
      fs.mkdirSync(path.dirname(path.resolve(opts['cdx-out'])), { recursive: true });
      fs.writeFileSync(path.resolve(opts['cdx-out']), JSON.stringify(cdx.document, null, 2), 'utf8');
    }
    let signingKeyPem = opts['private-key'] ? fs.readFileSync(path.resolve(opts['private-key']), 'utf8') : null;
    let ephemeralPublicKeyPem = null;
    if (!signingKeyPem && opts['ephemeral-ed25519']) {
      const kp = generateEphemeralEd25519KeyPair();
      signingKeyPem = kp.privateKeyPem;
      ephemeralPublicKeyPem = kp.publicKeyPem;
    }
    const dsse = emitInTotoDsseAttestation({
      outPath: opts.out || null,
      subjectName: opts.app || inputObj.appName || 'remediation-bundle',
      commitSha: opts.commit || inputObj.commitSha || null,
      diffSha256: inputObj.diffSha256 || null,
      buildEvidence: inputObj.buildEvidence || { verified: Boolean(opts['build-verified']) },
      ciGateResult: inputObj.ciGateResult || null,
      iqReportUrl: inputObj.iqReportUrl || null,
      sealedTestHashes: inputObj.sealedTestHashes || [],
      cyclonedxSha256: cdx.sha256,
      signingKeyPem,
      hmacSecret: opts['hmac-secret'] || null
    });
    printJson({
      cyclonedx: { sha256: cdx.sha256, summary: cdx.summary, outPath: opts['cdx-out'] ? path.resolve(opts['cdx-out']) : null },
      dsse: { mode: dsse.mode, envelopeSha256: dsse.envelopeSha256, outPath: dsse.outPath, ephemeralPublicKeyPem }
    });
    return;
  }

  if (cmd === 'export-openrewrite') {
    const rulePath = opts.rule || positional[0];
    if (!rulePath) throw new Error('--rule <codemod-rule.json> is required');
    const ruleObj = JSON.parse(fs.readFileSync(path.resolve(rulePath), 'utf8'));
    printJson(exportDistilledRuleAsOpenRewriteYaml(ruleObj, { outPath: opts.out || null }));
    return;
  }

  if (cmd === 'tiered-package') {
    const payloadPath = opts.payload || positional[0];
    if (!payloadPath) throw new Error('--payload <json-file> is required');
    const payload = JSON.parse(fs.readFileSync(path.resolve(payloadPath), 'utf8'));
    const res = await buildTieredPrPackagesForRepo({
      ...payload,
      ...(opts['repo-slug'] ? { repoSlug: opts['repo-slug'] } : {}),
      ...(opts['workspace-root'] ? { workspaceOutputRoot: path.resolve(opts['workspace-root']) } : {}),
      compress: !opts['no-compress'],
      removeOriginalAfterCompress: !opts['keep-uncompressed']
    });
    printJson(res);
    return;
  }

  if (cmd === 'dashboard') {
    const action = positional[0] || opts.action || 'export';
    const rawDbPath = opts['db-path'] || opts.db || process.env.CYBER_LEDGER_DB_PATH || process.env.FOSS_LEDGER_DB_PATH || null;
    const rawStore = opts.store || opts['data-dir'] || process.env.CYBER_DATA_DIR || process.env.FOSS_DATA_DIR || null;
    const targetDbPath = rawDbPath
      ? path.resolve(rawDbPath)
      : path.join(path.resolve(rawStore || '.foss-remediator/cyber-ledger'), 'foss-ledger.sqlite');
    const explicitPlan = opts['schema-map'] ? JSON.parse(fs.readFileSync(path.resolve(opts['schema-map']), 'utf8')) : null;
    const vsMapPath = opts['value-stream-map'] ? path.resolve(opts['value-stream-map']) : null;
    const ragPolicyPath = opts['rag-policy'] ? path.resolve(opts['rag-policy']) : null;
    const taskType = opts.task || 'foss-remediation';

    if (action === 'map-value-streams') {
      const mapFile = opts.map || opts['value-stream-map'] || positional[1];
      if (!mapFile) throw new Error('--map <csv|json> is required for dashboard map-value-streams');
      const entries = parseValueStreamMapFile(mapFile);
      const ledger = openCyberLedger(rawStore ? path.resolve(rawStore) : null, { readonly: false, dbPath: targetDbPath });
      try {
        printJson(ledger.updateApplicationValueStreams(entries));
      } finally {
        ledger.close();
      }
      return;
    }

    if (action === 'schema-check') {
      const db = new DatabaseSync(targetDbPath, { readOnly: true });
      applySotaSqlitePragmas(db, { readonly: true });
      try {
        const res = await reconcileSqliteSchema(db, {
          dbPath: targetDbPath,
          readonly: true,
          explicitPlan
        });
        printJson(res);
      } finally {
        db.close();
      }
      return;
    }

    if (action === 'presets') {
      printJson({
        presets: Object.values(DASHBOARD_PRESETS),
        themes: Object.keys(DASHBOARD_THEMES),
        widgets: AVAILABLE_WIDGETS
      });
      return;
    }

    if (action === 'context') {
      const richCtx = await extractRichSqliteDashboardContext(targetDbPath, {
        snapshotDate: opts.date || null,
        taskType,
        filterValueStream: opts['value-stream'] || null,
        filterEcosystem: opts.ecosystem || null,
        minSeverity: opts['min-severity'] || null,
        onlyOpen: Boolean(opts['only-open']),
        valueStreamMapPath: vsMapPath,
        ragPolicyPath,
        explicitPlan
      });
      if (opts.full) {
        printJson(richCtx);
      } else {
        printJson(
          buildDashboardGenerationPacket({
            richContext: richCtx,
            userPrompt: opts.prompt || 'Generate a tailored HTML dashboard from rich SQLite remediation context',
            outputMode: opts['output-mode'] === 'custom-html' ? 'custom-html' : 'spec'
          })
        );
      }
      return;
    }

    if (action === 'generate' || action === 'validate-html') {
      const specObj = opts.spec ? JSON.parse(fs.readFileSync(path.resolve(opts.spec), 'utf8')) : null;
      const customHtml = opts.html ? fs.readFileSync(path.resolve(opts.html), 'utf8') : null;
      if (action === 'validate-html' && !customHtml) {
        throw new Error('--html <draft.html> is required for dashboard validate-html');
      }
      const preset = opts.preset || specObj?.preset || 'executive';
      const outPath = path.resolve(
        opts.out || path.join(path.dirname(targetDbPath), `DASHBOARD_${preset}.html`)
      );
      const res = await generateDashboardFromSqlite({
        dbPath: targetDbPath,
        outPath,
        preset,
        spec: specObj,
        customHtml,
        theme: opts.theme || null,
        title: opts.title || null,
        subtitle: opts.subtitle || null,
        snapshotDate: opts.date || null,
        taskType,
        filterValueStream: opts['value-stream'] || null,
        filterEcosystem: opts.ecosystem || null,
        minSeverity: opts['min-severity'] || null,
        onlyOpen: Boolean(opts['only-open']),
        valueStreamMapPath: vsMapPath,
        ragPolicyPath,
        explicitPlan
      });
      printJson(res);
      return;
    }

    if (action === 'export') {
      const outPath = path.resolve(opts.out || path.join(path.dirname(targetDbPath), 'EXECUTIVE_DASHBOARD.html'));
      const data = await buildExecutiveDashboardData(targetDbPath, {
        snapshotDate: opts.date || null,
        taskType,
        filterValueStream: opts['value-stream'] || null,
        valueStreamMapPath: vsMapPath,
        ragPolicyPath,
        explicitPlan
      });
      printJson(exportExecutiveDashboardHtml(outPath, data, { title: opts.title || undefined }));
      return;
    }

    if (action === 'serve') {
      const srv = await startExecutiveDashboardServer({
        dbPath: targetDbPath,
        port: Number(opts.port || 8787),
        host: opts.host || '127.0.0.1',
        taskType,
        valueStreamMapPath: vsMapPath,
        ragPolicyPath,
        explicitPlan,
        title: opts.title || undefined
      });
      printJson({ listening: true, url: srv.url, host: srv.host, port: srv.port, dbPath: targetDbPath });
      const shutdown = async () => {
        await srv.close();
        process.exit(0);
      };
      process.once('SIGINT', shutdown);
      process.once('SIGTERM', shutdown);
      return;
    }

    throw new Error(`Unknown dashboard action: ${action}. Use generate | export | serve | context | validate-html | presets | schema-check | map-value-streams.`);
  }

  if (cmd === 'memory') {
    const action = String(positional[0] || 'stats').toLowerCase();
    const storeDir = opts.store || opts['data-dir'] ? path.resolve(opts.store || opts['data-dir']) : null;
    const explicitDbPath = opts['db-path'] ? path.resolve(opts['db-path']) : null;
    const readonly = action === 'stats' || action === 'leaderboard' || action === 'repo-profile';
    const ledger = openCyberLedger(storeDir, { readonly, dbPath: explicitDbPath });
    try {
      if (action === 'stats') {
        printJson(ledger.memory.getMemoryStats());
      } else if (action === 'leaderboard') {
        printJson({
          strategies: ledger.memory.getStrategyLeaderboard({
            limit: Number(opts.limit || 20),
            scope: opts.scope || null,
            status: opts.status || null
          })
        });
      } else if (action === 'repo-profile') {
        const appId = opts.app || opts['application-id'] || positional[1];
        if (!appId) throw new Error('memory repo-profile requires --app <applicationId>');
        printJson(ledger.memory.getRepoProfile(appId) || { found: false, applicationId: appId });
      } else if (action === 'consolidate') {
        const res = await runSleepConsolidation(ledger, {
          maxEpisodes: Number(opts['max-episodes'] || 200),
          promoteGlobalThreshold: Number(opts['promote-threshold'] || 2)
        });
        printJson(res);
      } else {
        throw new Error(`Unknown memory action: ${action}. Use stats | leaderboard | repo-profile | consolidate.`);
      }
    } finally {
      ledger.close();
    }
    return;
  }

  if (cmd === 'rsi') {
    const action = String(positional[0] || 'evolve').toLowerCase();
    const repoRoot = path.resolve(opts.repo || process.cwd());
    if (action === 'constitutional-check') {
      printJson(computeConstitutionalFingerprint(repoRoot));
      return;
    }
    const storeDir = opts.store || opts['data-dir'] ? path.resolve(opts.store || opts['data-dir']) : null;
    const explicitDbPath = opts['db-path'] ? path.resolve(opts['db-path']) : null;
    const ledger = storeDir || explicitDbPath ? openCyberLedger(storeDir, { readonly: false, dbPath: explicitDbPath }) : null;
    try {
      if (action === 'harvest-evals') {
        if (!ledger) throw new Error('rsi harvest-evals requires --store or --db-path');
        const outDir = path.resolve(opts.out || path.join(repoRoot, 'evals', 'harvested'));
        printJson(harvestAnonymizedEvalFixtures({ ledger, outDir, maxFixtures: Number(opts.limit || 25) }));
      } else if (action === 'evolve') {
        const outDir = path.resolve(opts.out || path.join(repoRoot, '.foss-remediator', 'rsi-proposals'));
        const res = await runOfflineRsiEvolution({
          repoRoot,
          ledger,
          outDir,
          harvestedOutDir: opts['harvest-dir'] ? path.resolve(opts['harvest-dir']) : null
        });
        printJson(res);
      } else {
        throw new Error(`Unknown rsi action: ${action}. Use evolve | harvest-evals | constitutional-check.`);
      }
    } finally {
      ledger?.close?.();
    }
    return;
  }

  if (cmd === 'eval') {
    const { runOfflineModelEvalSuite } = await import('../evals/foss-eval-runner.mjs');
    const storeDir = opts.store || opts['data-dir'] ? path.resolve(opts.store || opts['data-dir']) : null;
    const explicitDbPath = opts['db-path'] ? path.resolve(opts['db-path']) : null;
    const ledger = storeDir || explicitDbPath ? openCyberLedger(storeDir, { readonly: false, dbPath: explicitDbPath }) : null;
    try {
      const evalRes = await runOfflineModelEvalSuite({
        ledger,
        modelName: opts.model || 'deterministic-v6-baseline'
      });
      printJson(evalRes);
      if (!evalRes.promoted) process.exitCode = 1;
    } finally {
      ledger?.close?.();
    }
    return;
  }

  if (cmd === 'db-optimize' || cmd === 'db-health') {
    const storeDir = opts.store || opts['data-dir'] ? path.resolve(opts.store || opts['data-dir']) : null;
    const explicitDbPath = opts['db-path'] ? path.resolve(opts['db-path']) : null;
    const isReadonly = cmd === 'db-health';
    const ledger = openCyberLedger(storeDir, { readonly: isReadonly, dbPath: explicitDbPath });
    try {
      const maintenance =
        cmd === 'db-optimize'
          ? ledger.optimizeDatabase({
              fullAnalyze: Boolean(opts.analyze ?? true),
              walCheckpoint: Boolean(opts.checkpoint),
              checkpointMode: opts['checkpoint-mode'] || 'PASSIVE',
              incrementalVacuumPages: Number(opts['vacuum-pages'] || 0)
            })
          : null;
      const health = ledger.inspectDatabaseHealth({
        snapshotDate: opts.date || null,
        taskType: opts.task || 'foss-remediation'
      });
      printJson({
        command: cmd,
        ...(maintenance ? { maintenance } : {}),
        health
      });
    } finally {
      ledger.close();
    }
    return;
  }

  if (cmd === 'skills') {
    const dirs = opts.dir
      ? String(opts.dir).split(',').map((s) => path.resolve(s.trim())).filter(Boolean)
      : [path.resolve('packages/foss-remediator-skill'), path.resolve('packages/skills')];
    printJson({
      tasks: listCyberTasks(),
      skills: discoverMarkdownSkills(dirs)
    });
    return;
  }

  if (cmd === 'status') {
    const target = path.resolve(opts.target || positional[0] || '.');
    printJson(loadState(target) || { active: false, target });
    return;
  }

  throw new Error(`Unknown command: ${cmd}`);
}

main().catch((err) => {
  console.error(`[foss-remediator] ERROR: ${err.message}`);
  process.exit(1);
});
