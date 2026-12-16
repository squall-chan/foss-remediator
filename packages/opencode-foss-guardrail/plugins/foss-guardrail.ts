import { Plugin } from "@opencode/plugin";
import fs from "node:fs";
import path from "node:path";

import { evaluateAfterTool, evaluateBeforeTool, evaluateSessionCompletion } from "../vendor/harness/lib/policy-engine.mjs";
import { detectAdapter } from "../vendor/harness/lib/adapter-loader.mjs";
import { groupByRepo, parseCiCsvFile } from "../vendor/harness/lib/csv-intake.mjs";
import { acquireRepo } from "../vendor/harness/lib/repo-manager.mjs";
import { buildRepoMap, getCoverageMap, queryDependencySlice } from "../vendor/harness/lib/repo-map.mjs";
import { classifyTrack, compareVersions, normalizeScaInput } from "../vendor/harness/lib/sca-normalizer.mjs";
import { analyzeMajorUpgradeImpact, generateNoFixProposal } from "../vendor/harness/lib/impact-analyzer.mjs";
import { createOpenVexDocument, writeOpenVexFile } from "../vendor/harness/lib/openvex.mjs";
import { captureGoldenMaster, diffGoldenMaster } from "../vendor/harness/lib/golden-master.mjs";
import { createCheckpoint, measureBlastRadius, rollbackCheckpoint } from "../vendor/harness/lib/blast-radius.mjs";
import { writeEvidenceBundle, writeHumanReviewReport, writeSessionSummary } from "../vendor/harness/lib/evidence-bundler.mjs";
import { computeArchitecturalImpact } from "../vendor/harness/lib/architectural-narrative.mjs";
import { runEnvPreflight } from "../vendor/harness/lib/env-preflight.mjs";
import {
  aggregatePortfolioResults,
  aggregateSavedPortfolio,
  collectAppResultsFromWorkspaces,
  retryFailedPortfolioApps,
  runParallelPortfolio,
  writeExecutivePortfolioSummary
} from "../vendor/harness/lib/portfolio-orchestrator.mjs";
import { buildQuarantineRecoveryPlan, detectNexusQuarantine } from "../vendor/harness/lib/nexus-quarantine.mjs";
import { lookupReliableCveFix } from "../vendor/harness/lib/advisory-lookup.mjs";
import { queryNexusAvailableVersions, reconcileFixWithNexus } from "../vendor/harness/lib/nexus-registry.mjs";
import { enhanceReachability } from "../vendor/harness/lib/native-reachability.mjs";
import {
  enrichCsvRowsWithSonatypeIq,
  extractCveDetailsFromIqReport,
  fetchSonatypeIqReport,
  summarizeSonatypeIqReport
} from "../vendor/harness/lib/sonatype-iq.mjs";
import { loadSdlcContext } from "../vendor/harness/lib/sdlc-context.mjs";
import { FOSS_TOOL_SCHEMAS, executeFossTool } from "../vendor/harness/lib/tool-dispatcher.mjs";
import {
  evaluateTestConfidence,
  generateTestPlan,
  scaffoldTestCases
} from "../vendor/harness/lib/test-generator.mjs";
import {
  PHASES,
  TRACKS,
  appendAuditLog,
  getStateDir,
  initSession,
  loadState,
  recordBaselineQuarantine,
  registerCve,
  saveState,
  sealBaselineFiles,
  setActiveCve,
  transitionPhase
} from "../vendor/harness/lib/state-machine.mjs";

/**
 * OpenCode v2 Native Plugin: Polyglot Minimal-Impact FOSS Vulnerability Remediator.
 *
 * Registers:
 * 1. Hard Guardrail Hooks (GR-001..GR-009 + JSONL Audit Log) via context.tool.hook("execute.before" | "execute.after")
 * 2. Seven Custom Polyglot Tools via context.tool.transform:
 *    - foss_state, foss_repo_map, foss_sca, foss_impact, foss_vex, foss_golden_master, foss_audit
 */
export default Plugin.define({
  id: "foss-remediator-guardrail",

  async setup(context) {
    const workspaceDir = String(context.location?.directory || process.cwd());
    // Minified JSON output saves 25-35% whitespace tokens on every LLM tool call (set FOSS_PRETTY_JSON=1 for debug)
    const compactJson = (val: unknown) =>
      process.env.FOSS_PRETTY_JSON === "1" ? JSON.stringify(val, null, 2) : JSON.stringify(val);

    // 1. Pre-execution Guardrail Hook (GR-001, GR-002, GR-003, GR-004, GR-005, GR-007, GR-008, GR-009)
    await context.tool.hook("execute.before", async (evt) => {
      const decision = evaluateBeforeTool({
        tool: evt.tool,
        args: (evt.input as Record<string, any>) || {},
        cwd: workspaceDir
      });
      if (!decision.allow) {
        try {
          if (loadState(workspaceDir)) {
            appendAuditLog(workspaceDir, {
              sessionID: String((evt as any).sessionID || ""),
              agent: String((evt as any).agent || "opencode"),
              tool: evt.tool,
              decision: "BLOCK",
              ruleId: decision.ruleId,
              reason: decision.reason
            });
          }
        } catch {
          // Never mask the guardrail block error
        }
        throw new Error(`[FOSS-GUARDRAIL ${decision.ruleId}] BLOCKED: ${decision.reason}`);
      }
    });

    // 2. Post-execution Blast-Radius & Immutable Audit Hook (GR-005, GR-006)
    await context.tool.hook("execute.after", async (evt) => {
      const post = evaluateAfterTool({
        tool: evt.tool,
        args: (evt.input as Record<string, any>) || {},
        cwd: workspaceDir,
        agent: String(evt.agent || "opencode"),
        sessionID: String(evt.sessionID || "")
      });
      if (!post.allow && post.warning && evt.status === "completed" && evt.result) {
        const prev = typeof evt.result.content === "string" ? evt.result.content : "";
        evt.result = {
          ...evt.result,
          content: `${prev}\n\n[FOSS-GUARDRAIL ${post.ruleId} WARNING] ${post.warning}`
        };
      }
    });

    // 3. Register all 7 Polyglot FOSS Remediation Custom Tools into OpenCode v2 (pinned in Code Mode)
    await context.tool.transform((tools) => {
      const pinnedOpts = { codemode: { pinned: true } } as const;
      tools.add({
        name: "foss_state",
        options: pinnedOpts,
        description:
          "Manage per-CVE FOSS remediation workflow state, phase transitions, baseline sealing, and human-approval markers in .foss-remediator/state.json.",
        input: {
          type: "object",
          properties: {
            action: {
              type: "string",
              enum: ["status", "init", "set-active", "transition", "seal-baseline", "approve-plan", "record-quarantine"]
            },
            targetDir: { type: "string", description: "Target repository directory" },
            ecosystem: { type: "string" },
            cveId: { type: "string" },
            nextPhase: { type: "string" },
            files: { type: "array", items: { type: "string" } },
            buildLog: { type: "string" }
          },
          required: ["action", "targetDir"]
        },
        async execute(input: any) {
          const dir = path.resolve(workspaceDir, input.targetDir);
          const cveId = input.cveId ? String(input.cveId).toUpperCase() : undefined;
          let res: unknown;
          if (input.action === "status") res = loadState(dir) || { active: false, targetDir: dir };
          else if (input.action === "init") res = initSession(dir, { ecosystem: input.ecosystem || "unknown" });
          else if (input.action === "set-active") res = setActiveCve(dir, cveId || null);
          else if (input.action === "transition") {
            if (!cveId || !input.nextPhase) throw new Error("cveId and nextPhase are required");
            res = transitionPhase(dir, cveId, input.nextPhase);
          } else if (input.action === "seal-baseline") {
            if (!cveId || !input.files?.length) throw new Error("cveId and files[] are required");
            res = sealBaselineFiles(dir, cveId, input.files);
          } else if (input.action === "approve-plan") {
            if (!cveId) throw new Error("cveId is required");
            res = registerCve(dir, { cveId, humanApprovedPlan: true });
          } else if (input.action === "record-quarantine") {
            if (!cveId) throw new Error("cveId is required");
            const detected = detectNexusQuarantine({ output: input.buildLog || "" });
            const st = recordBaselineQuarantine(dir, cveId, {
              vendor: detected.vendor || "sonatype-nexus-firewall",
              quarantinedArtifacts: detected.quarantinedArtifacts,
              detail: detected.rawExcerpt || input.buildLog || "",
              sealedFiles: input.files || []
            });
            const c = st.cves[cveId];
            res = {
              recorded: true,
              cveId,
              phase: c.phase,
              detected,
              recoveryPlan: buildQuarantineRecoveryPlan({
                track: c.track,
                cveId,
                packageKey: c.packageKey,
                installedVersion: c.installedVersion,
                targetVersion: c.targetVersion,
                quarantineInfo: detected
              })
            };
          } else {
            throw new Error(`Unsupported action: ${input.action}`);
          }
          return { content: JSON.stringify(res) };
        }
      });

      tools.add({
        name: "foss_repo_map",
        options: pinnedOpts,
        description:
          "Context-efficient structural source map tool. Builds cached .foss-remediator/repo-map.json and returns dependency-ranked, token-budgeted call-graph slices (<=1500 tokens) instead of reading whole repos.",
        input: {
          type: "object",
          properties: {
            action: { type: "string", enum: ["build", "slice", "coverage-map"] },
            targetDir: { type: "string" },
            cveId: { type: "string" },
            importPrefixes: { type: "array", items: { type: "string" } },
            targetFiles: { type: "array", items: { type: "string" } },
            maxTokens: { type: "number" }
          },
          required: ["action", "targetDir"]
        },
        async execute(input: any) {
          const dir = path.resolve(workspaceDir, input.targetDir);
          const det = await detectAdapter(dir);
          const repoMap = buildRepoMap(dir, { ecosystem: det.ecosystem });

          if (input.action === "build") {
            return {
              content: compactJson(
                {
                  ecosystem: det.ecosystem,
                  summary: repoMap.summary,
                  topCentralFiles: [...repoMap.files]
                    .sort((a, b) => b.centralityScore - a.centralityScore)
                    .slice(0, 10)
                    .map((f) => ({
                      path: f.path,
                      role: f.role,
                      centralityScore: f.centralityScore,
                      endpoints: f.httpEndpoints
                    }))
                },
                null,
                2
              )
            };
          }
          if (input.action === "slice") {
            let importPrefixes = input.importPrefixes || [];
            let symbolPatterns: string[] = [];
            if (input.cveId) {
              const enriched = normalizeScaInput([{ cveId: input.cveId }], { format: "csv" })[0];
              if (!importPrefixes.length) importPrefixes = enriched.importPrefixes;
              symbolPatterns = enriched.vulnerableSymbols;
            }
            const slice = queryDependencySlice(repoMap, {
              repoDir: dir,
              importPrefixes,
              symbolPatterns,
              maxTokens: input.maxTokens || 1500
            });
            return { content: JSON.stringify(slice) };
          }
          if (input.action === "coverage-map") {
            return { content: compactJson(getCoverageMap(repoMap, input.targetFiles || [])) };
          }
          throw new Error(`Unsupported action: ${input.action}`);
        }
      });

      tools.add({
        name: "foss_sca",
        options: pinnedOpts,
        description:
          "Polyglot CI CSV/SCA/SBOM intake, Sonatype IQ report querying & enrichment, parallel divide-and-conquer portfolio remediation & executive summary aggregation, reachability triage, SemVer minor-first + >=3-month EOL track routing, and read-only Oracle 4 rescan.",
        input: {
          type: "object",
          properties: {
            action: { type: "string", enum: ["batch-csv", "portfolio-run", "portfolio-retry", "portfolio-aggregate", "iq-query", "advisory-lookup", "nexus-check", "triage-repo", "rescan"] },
            csvPath: { type: "string" },
            repoMapPath: { type: "string" },
            iqReport: { type: "string" },
            iqReportMapPath: { type: "string" },
            confluenceMapPath: { type: "string" },
            advisoryMapPath: { type: "string" },
            nexusMapPath: { type: "string" },
            nexusUrl: { type: "string" },
            allowLiveAdvisory: { type: "boolean" },
            runtimeTracePath: { type: "string" },
            preferMinorOverVex: { type: "boolean" },
            packageKey: { type: "string" },
            installedVersion: { type: "string" },
            ecosystem: { type: "string" },
            outDir: { type: "string" },
            workRoot: { type: "string" },
            concurrency: { type: "number" },
            runId: { type: "string" },
            applyQuickWins: { type: "boolean" },
            skipAggregate: { type: "boolean" },
            repoDirs: { type: "array", items: { type: "string" } },
            repoUrl: { type: "string" },
            targetDir: { type: "string" },
            scaReportPath: { type: "string" },
            cveId: { type: "string" },
            minEolMonths: { type: "number" },
            skipMavenExec: { type: "boolean" }
          },
          required: ["action"]
        },
        async execute(input: any) {
          if (input.action === "batch-csv") {
            if (!input.csvPath) throw new Error("csvPath is required for batch-csv");
            const { rows, warnings } = parseCiCsvFile(path.resolve(workspaceDir, input.csvPath));
            const grouped = groupByRepo(rows);
            const repoMap = input.repoMapPath
              ? JSON.parse(fs.readFileSync(path.resolve(workspaceDir, input.repoMapPath), "utf8"))
              : {};
            const workRoot = path.resolve(workspaceDir, ".foss-remediator/workspaces");
            const runId = new Date().toISOString().slice(0, 10);
            const repos = [];
            for (const [repoUrl, repoRows] of grouped.entries()) {
              const acq = acquireRepo(repoUrl, { workRoot, repoMap, runId });
              if (!loadState(acq.repoDir)) {
                initSession(acq.repoDir, { ecosystem: "pending", repoUrl, branch: acq.branch });
              }
              repos.push({ ...acq, cves: repoRows.map((r) => r.cveId) });
            }
            return { content: compactJson({ runId, totalRows: rows.length, warnings, repositories: repos }) };
          }

          if (input.action === "iq-query") {
            if (!input.iqReport) throw new Error("iqReport is required for iq-query");
            const iqReportMap = input.iqReportMapPath
              ? JSON.parse(fs.readFileSync(path.resolve(workspaceDir, input.iqReportMapPath), "utf8"))
              : {};
            const fetched = await fetchSonatypeIqReport(input.iqReport, { iqReportMap, baseDir: workspaceDir });
            if (!fetched.loaded) {
              return { content: compactJson({ loaded: false, reportUrl: input.iqReport, warning: fetched.warning }) };
            }
            const out = input.cveId
              ? { loaded: true, source: fetched.source, ...extractCveDetailsFromIqReport(fetched.data, { cveId: input.cveId, reportUrl: input.iqReport }) }
              : { loaded: true, source: fetched.source, ...summarizeSonatypeIqReport(fetched.data, { reportUrl: input.iqReport }) };
            return { content: compactJson(out) };
          }

          if (input.action === "advisory-lookup") {
            if (!input.cveId) throw new Error("cveId is required for advisory-lookup");
            const advisoryMap = input.advisoryMapPath
              ? JSON.parse(fs.readFileSync(path.resolve(workspaceDir, input.advisoryMapPath), "utf8"))
              : {};
            const out = await lookupReliableCveFix(input.cveId, {
              packageKey: input.packageKey || null,
              ecosystem: input.ecosystem || null,
              advisoryMap,
              allowNetwork: Boolean(input.allowLiveAdvisory)
            });
            return { content: compactJson(out) };
          }

          if (input.action === "nexus-check") {
            if (!input.cveId || !input.packageKey) throw new Error("cveId and packageKey are required for nexus-check");
            const advisoryMap = input.advisoryMapPath
              ? JSON.parse(fs.readFileSync(path.resolve(workspaceDir, input.advisoryMapPath), "utf8"))
              : {};
            const nexusVersionMap = input.nexusMapPath
              ? JSON.parse(fs.readFileSync(path.resolve(workspaceDir, input.nexusMapPath), "utf8"))
              : {};
            const advisory = await lookupReliableCveFix(input.cveId, {
              packageKey: input.packageKey,
              ecosystem: input.ecosystem || null,
              advisoryMap,
              allowNetwork: Boolean(input.allowLiveAdvisory)
            });
            const nexusInfo = await queryNexusAvailableVersions({
              ecosystem: input.ecosystem || null,
              packageKey: input.packageKey,
              nexusUrl: input.nexusUrl || null,
              nexusVersionMap
            });
            const reconciliation = reconcileFixWithNexus({
              packageKey: input.packageKey,
              installedVersion: input.installedVersion || "0.0.0",
              reliableFixedVersions: advisory.fixedVersions,
              nexusInfo,
              minEolMonths: Number(input.minEolMonths ?? 3)
            });
            return { content: compactJson({ advisory, nexusInfo, reconciliation }) };
          }

          if (input.action === "portfolio-run") {
            if (!input.csvPath) throw new Error("csvPath is required for portfolio-run");
            const repoMap = input.repoMapPath
              ? JSON.parse(fs.readFileSync(path.resolve(workspaceDir, input.repoMapPath), "utf8"))
              : {};
            const iqReportMap = input.iqReportMapPath
              ? JSON.parse(fs.readFileSync(path.resolve(workspaceDir, input.iqReportMapPath), "utf8"))
              : {};
            const confluenceMap = input.confluenceMapPath
              ? JSON.parse(fs.readFileSync(path.resolve(workspaceDir, input.confluenceMapPath), "utf8"))
              : {};
            const advisoryMap = input.advisoryMapPath
              ? JSON.parse(fs.readFileSync(path.resolve(workspaceDir, input.advisoryMapPath), "utf8"))
              : {};
            const nexusVersionMap = input.nexusMapPath
              ? JSON.parse(fs.readFileSync(path.resolve(workspaceDir, input.nexusMapPath), "utf8"))
              : {};
            const runtimeTrace = input.runtimeTracePath
              ? fs.readFileSync(path.resolve(workspaceDir, input.runtimeTracePath), "utf8")
              : null;
            const res = await runParallelPortfolio({
              csvPath: path.resolve(workspaceDir, input.csvPath),
              repoMap,
              iqReportMap,
              confluenceMap,
              advisoryMap,
              allowLiveAdvisory: Boolean(input.allowLiveAdvisory),
              nexusUrl: input.nexusUrl || null,
              nexusVersionMap,
              verifyBuild: input.verifyBuild !== false,
              useWorktree: Boolean(input.useWorktree),
              enforceCooldown: Boolean(input.enforceCooldown),
              enableNativeReachability: Boolean(input.enableNativeReachability),
              preferMinorOverVex: Boolean(input.preferMinorOverVex),
              runtimeTrace,
              workRoot: input.workRoot ? path.resolve(workspaceDir, input.workRoot) : undefined,
              outDir: path.resolve(workspaceDir, input.outDir || ".foss-remediator/portfolio"),
              concurrency: input.concurrency && input.concurrency !== "auto" ? Number(input.concurrency) : "auto",
              baseBranch: input.baseBranch || "main",
              showProgress: input.showProgress !== false,
              minEolMonths: Number(input.minEolMonths ?? 3),
              runId: input.runId || null,
              applyQuickWins: input.applyQuickWins !== false,
              skipAggregate: Boolean(input.skipAggregate)
            });
            if (!res.aggregated) {
              return { content: compactJson({ runId: res.runId, aggregated: false, appResultsDir: res.appResultsDir, runLogPath: res.runLogPath || null, warnings: res.warnings }) };
            }
            return {
              content: compactJson(
                {
                  runId: res.runId,
                  aggregated: true,
                  warnings: res.warnings,
                  appResultsDir: res.appResultsDir,
                  runLogPath: res.runLogPath || null,
                  summary: {
                    totalApps: res.metrics.totalApps,
                    succeededApps: res.metrics.succeededApps,
                    failedApps: res.metrics.failedApps,
                    concurrency: res.metrics.concurrency,
                    durationMs: res.metrics.durationMs,
                    totalCves: res.metrics.totalCves,
                    sharedCvesCount: (res.metrics.sharedCves || []).length,
                    quarantinedTotal: res.metrics.quarantinedTotal,
                    clearedTotal: res.metrics.clearedTotal,
                    remainingTotal: res.metrics.remainingTotal,
                    clearanceRatePct: res.metrics.clearanceRatePct,
                    remainingByCriticality: res.metrics.remainingByCriticality
                  },
                  outputs: res.outputs
                },
                null,
                2
              )
            };
          }

          if (input.action === "portfolio-retry") {
            if (!input.csvPath) throw new Error("csvPath is required for portfolio-retry");
            const repoMap = input.repoMapPath
              ? JSON.parse(fs.readFileSync(path.resolve(workspaceDir, input.repoMapPath), "utf8"))
              : {};
            const res = await retryFailedPortfolioApps({
              csvPath: path.resolve(workspaceDir, input.csvPath),
              outDir: path.resolve(workspaceDir, input.outDir || ".foss-remediator/portfolio"),
              repoMap,
              concurrency: Number(input.concurrency || 4),
              runId: input.runId || null,
              skipAggregate: Boolean(input.skipAggregate)
            });
            return { content: JSON.stringify(res) };
          }

          if (input.action === "portfolio-aggregate") {
            const outDir = path.resolve(workspaceDir, input.outDir || ".foss-remediator/portfolio");
            const repoDirs = (input.repoDirs || []).map((d: string) => path.resolve(workspaceDir, d));
            const res = aggregateSavedPortfolio({
              outDir,
              repoDirs,
              runId: input.runId || null
            });
            return {
              content: compactJson(
                {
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
                  outputs: res.outputs
                },
                null,
                2
              )
            };
          }

          const dir = path.resolve(workspaceDir, input.targetDir || ".");
          const det = await detectAdapter(dir);

          if (input.action === "rescan") {
            if (!input.cveId) throw new Error("cveId is required for rescan");
            const cveId = String(input.cveId).toUpperCase();
            const inv = await det.adapter.inventory(dir, { skipMavenExec: Boolean(input.skipMavenExec) });
            const persisted = loadState(dir)?.cves?.[cveId] || {};
            const finding = normalizeScaInput([{ cveId, packageKey: persisted.packageKey }], {
              format: "csv",
              repoInventory: inv
            })[0];
            const minFixed = finding.fixedVersions?.length ? [...finding.fixedVersions].sort(compareVersions)[0] : null;
            const cleared =
              !finding.installedVersion || (minFixed ? compareVersions(finding.installedVersion, minFixed) >= 0 : false);
            return {
              content: JSON.stringify(
                {
                  cveId,
                  packageKey: finding.packageKey,
                  installedVersion: finding.installedVersion || "REMOVED",
                  minFixedVersion: minFixed,
                  cleared,
                  coConsumers: inv.coConsumers?.[finding.packageKey] || []
                },
                null,
                2
              )
            };
          }

          const repoMap = buildRepoMap(dir, { ecosystem: det.ecosystem });
          const inv = await det.adapter.inventory(dir, { skipMavenExec: Boolean(input.skipMavenExec) });
          const existingState = loadState(dir);
          const filterRepoUrl = input.repoUrl || existingState?.repoUrl || null;

          let rawInput: any;
          let format = "auto";
          let iqSummary: any = null;
          if (input.csvPath) {
            const resolvedCsv = path.resolve(workspaceDir, input.csvPath);
            const parsed = parseCiCsvFile(resolvedCsv).rows;
            const scoped = filterRepoUrl ? parsed.filter((r) => r.repoUrl === filterRepoUrl) : parsed;
            const iqReportMap = input.iqReportMapPath
              ? JSON.parse(fs.readFileSync(path.resolve(workspaceDir, input.iqReportMapPath), "utf8"))
              : {};
            const enriched = await enrichCsvRowsWithSonatypeIq(scoped, {
              iqReportMap,
              baseDir: path.dirname(resolvedCsv)
            });
            rawInput = enriched.rows;
            iqSummary = enriched.iqSummary;
            format = "csv";
          } else {
            const reportFile = path.resolve(dir, input.scaReportPath || "sca-report.json");
            rawInput = JSON.parse(fs.readFileSync(reportFile, "utf8"));
          }

          const minEolMonths = input.minEolMonths ?? 3;
          if (!existingState) {
            initSession(dir, { ecosystem: det.ecosystem, repoUrl: filterRepoUrl, policy: { minEolMonths } });
          }

          const findings = normalizeScaInput(rawInput, { format, repoInventory: inv });
          const triaged = [];
          const runtimeTrace = input.runtimeTracePath
            ? fs.readFileSync(path.resolve(workspaceDir, input.runtimeTracePath), "utf8")
            : null;
          for (const f of findings) {
            const baseReach = await det.adapter.reachability(dir, f, { coConsumers: inv.coConsumers });
            const reach = enhanceReachability({
              repoDir: dir,
              repoMap,
              ecosystem: det.ecosystem,
              finding: f,
              baseReachability: baseReach,
              inventory: inv,
              enableNativeTools: Boolean(input.enableNativeReachability),
              runtimeTrace
            });
            const route = classifyTrack(f, reach, {
              minEolMonths,
              preferMinorOverVex: Boolean(input.preferMinorOverVex)
            });
            const prevPhase = loadState(dir)?.cves?.[f.cveId]?.phase;
            registerCve(dir, {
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
              rejectedImminentEol: route.rejectedImminentEol
            });
            if (!prevPhase || prevPhase === PHASES.IDLE) {
              transitionPhase(dir, f.cveId, PHASES.TRIAGED);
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

          return {
            content: JSON.stringify(
              { ecosystem: det.ecosystem, repoUrl: filterRepoUrl, resolutionSource: inv.resolutionSource, triaged },
              null,
              2
            )
          };
        }
      });

      tools.add({
        name: "foss_impact",
        options: pinnedOpts,
        description:
          "Deep-dive analyzer for Track D (Major upgrades: coverage gap, transitive conflicts, breaking APIs, supplemented test proposal) and Track E (No upstream fix: 5-option remediation plan proposal).",
        input: {
          type: "object",
          properties: {
            targetDir: { type: "string" },
            cveId: { type: "string" },
            skipMavenExec: { type: "boolean" },
            apiDiffReport: { type: "string" },
            failureDiagnostics: { type: "string" }
          },
          required: ["targetDir", "cveId"]
        },
        async execute(input: any) {
          const dir = path.resolve(workspaceDir, input.targetDir);
          const cveId = String(input.cveId).toUpperCase();
          const det = await detectAdapter(dir);
          const repoMap = buildRepoMap(dir, { ecosystem: det.ecosystem });
          const inv = await det.adapter.inventory(dir, { skipMavenExec: Boolean(input.skipMavenExec) });
          const state = loadState(dir);
          const persisted = state?.cves?.[cveId] || {};
          const finding = normalizeScaInput(
            [{ cveId, packageKey: persisted.packageKey, installedVersion: persisted.installedVersion }],
            { format: "csv", repoInventory: inv }
          )[0];
          const reach = await det.adapter.reachability(dir, finding, { coConsumers: inv.coConsumers });
          const route = classifyTrack(finding, reach, { minEolMonths: state?.policy?.minEolMonths ?? 3 });
          finding.targetVersion = persisted.targetVersion || route.targetVersion;

          if (route.track === TRACKS.NO_FIX_REMEDIATION_PLAN || input.failureDiagnostics) {
            const prop = generateNoFixProposal({
              repoDir: dir,
              repoMap,
              finding,
              reachability: reach,
              failureDiagnostics: input.failureDiagnostics || null
            });
            if (loadState(dir)?.cves?.[cveId]?.phase === PHASES.TRIAGED) {
              transitionPhase(dir, cveId, PHASES.PROPOSAL_READY);
            }
            return {
              content: JSON.stringify(
                {
                  mode: "TRACK_E_NO_FIX_PROPOSAL",
                  markdownPath: prop.markdownPath,
                  jsonPath: prop.jsonPath,
                  recommendedOption: prop.recommendedOption
                },
                null,
                2
              )
            };
          }

          const impact = analyzeMajorUpgradeImpact({
            repoDir: dir,
            repoMap,
            finding,
            reachability: reach,
            apiDiffReport: input.apiDiffReport || null
          });
          if (loadState(dir)?.cves?.[cveId]?.phase === PHASES.TRIAGED) {
            transitionPhase(dir, cveId, PHASES.IMPACT_ASSESSED, { impactAssessed: true });
          }
          return { content: JSON.stringify({ mode: "TRACK_D_MAJOR_IMPACT", ...impact }) };
        }
      });

      tools.add({
        name: "foss_vex",
        options: pinnedOpts,
        description:
          "Generate and validate an OpenVEX v0.2.0 security advisory document for Track A unreachable CVEs or verified inline mitigations.",
        input: {
          type: "object",
          properties: {
            targetDir: { type: "string" },
            cveId: { type: "string" },
            productPurl: { type: "string" },
            status: { type: "string", enum: ["not_affected", "affected", "fixed", "under_investigation"] },
            justification: {
              type: "string",
              enum: [
                "component_not_present",
                "vulnerable_code_not_present",
                "vulnerable_code_not_in_execute_path",
                "vulnerable_code_cannot_be_controlled_by_adversary",
                "inline_mitigations_already_exist"
              ]
            },
            impactStatement: { type: "string" },
            evidenceRefs: { type: "array", items: { type: "string" } }
          },
          required: ["targetDir", "cveId", "productPurl", "impactStatement"]
        },
        async execute(input: any) {
          const dir = path.resolve(workspaceDir, input.targetDir);
          const cveId = String(input.cveId).toUpperCase();
          const doc = createOpenVexDocument({
            productPurl: input.productPurl,
            cveId,
            status: input.status || "not_affected",
            justification: input.justification || "vulnerable_code_not_in_execute_path",
            impactStatement: input.impactStatement,
            evidenceRefs: input.evidenceRefs || []
          });
          const outPath = path.join(getStateDir(dir), "evidence", cveId, `${cveId}.openvex.json`);
          writeOpenVexFile(outPath, doc);
          return { content: compactJson({ valid: true, outPath, doc }) };
        }
      });

      tools.add({
        name: "foss_golden_master",
        options: pinnedOpts,
        description:
          "Language-agnostic Golden Master characterization snapshot scrubber, canonical hasher, and behavioral parity diff oracle.",
        input: {
          type: "object",
          properties: {
            action: { type: "string", enum: ["capture", "diff"] },
            baselinePath: { type: "string" },
            candidatePath: { type: "string" },
            recordsJson: { type: "string" }
          },
          required: ["action", "baselinePath"]
        },
        async execute(input: any) {
          const basePath = path.resolve(workspaceDir, input.baselinePath);
          if (input.action === "capture") {
            const records = JSON.parse(input.recordsJson || "[]");
            return { content: compactJson(captureGoldenMaster(basePath, records)) };
          }
          if (!input.candidatePath) throw new Error("candidatePath is required for diff");
          const candPath = path.resolve(workspaceDir, input.candidatePath);
          return { content: compactJson(diffGoldenMaster(basePath, candPath)) };
        }
      });

      tools.add({
        name: "foss_audit",
        options: pinnedOpts,
        description:
          "Manage Phase 3 rollback checkpoints, measure blast radius against banking budgets (snapshot or git diff), and emit HKMA TM-G-1 / C-RAF compliance evidence bundles.",
        input: {
          type: "object",
          properties: {
            action: {
              type: "string",
              enum: [
                "preflight",
                "sdlc-context",
                "check-completion",
                "checkpoint",
                "rollback",
                "blast-radius",
                "bundle-evidence",
                "session-summary",
                "human-review-report",
                "ontology-bootstrap",
                "ontology-certify",
                "ontology-check-drift",
                "record-sdlc-link"
              ]
            },
            targetDir: { type: "string" },
            cveId: { type: "string" },
            agentMdPath: { type: "string" },
            dataDir: { type: "string" },
            dbPath: { type: "string" },
            ontologyDir: { type: "string" },
            confluenceMapPath: { type: "string" },
            fetchConfluence: { type: "boolean" },
            checkpointPath: { type: "string" },
            payloadJson: { type: "string" }
          },
          required: ["action", "targetDir"]
        },
        async execute(input: any) {
          const dir = path.resolve(workspaceDir, input.targetDir);
          const state = loadState(dir);
          if (input.action === "preflight") {
            return { content: compactJson(await runEnvPreflight(dir, { writeGuide: true })) };
          }
          if (input.action === "sdlc-context") {
            const confluenceMap = input.confluenceMapPath
              ? JSON.parse(fs.readFileSync(path.resolve(workspaceDir, input.confluenceMapPath), "utf8"))
              : {};
            const ctx = await loadSdlcContext(dir, {
              extraAgentMdPaths: input.agentMdPath ? [path.resolve(workspaceDir, input.agentMdPath)] : [],
              confluenceMap,
              fetchConfluence: Boolean(input.fetchConfluence)
            });
            return { content: compactJson(ctx) };
          }
          if (input.action === "check-completion") {
            return { content: compactJson(evaluateSessionCompletion(dir)) };
          }
          if (input.action === "checkpoint") {
            if (!input.cveId) throw new Error("cveId is required");
            const cp = createCheckpoint(dir, String(input.cveId).toUpperCase());
            return { content: compactJson({ cpPath: cp.cpPath, fileCount: Object.keys(cp.checkpoint.files).length }) };
          }
          if (input.action === "rollback") {
            if (!input.checkpointPath) throw new Error("checkpointPath is required");
            const cp = JSON.parse(fs.readFileSync(path.resolve(dir, input.checkpointPath), "utf8"));
            const rb = rollbackCheckpoint(dir, cp, state?.sealedBaselineFiles || []);
            const targetCve = String(input.cveId || state?.activeCveId || "").toUpperCase();
            if (state && targetCve && state.cves?.[targetCve]) {
              state.cves[targetCve].modifiedNonTestFiles = [];
              saveState(dir, state);
              try {
                transitionPhase(dir, targetCve, PHASES.PROPOSAL_READY);
              } catch {
                // Keep existing escalated phase
              }
            }
            return { content: compactJson({ ...rb, escalatedCve: targetCve || null }) };
          }
          if (input.action === "blast-radius") {
            const cp = input.checkpointPath
              ? JSON.parse(fs.readFileSync(path.resolve(dir, input.checkpointPath), "utf8"))
              : null;
            return {
              content: compactJson(
                measureBlastRadius(dir, {
                  baselineSnapshot: cp ? cp.files : null,
                  policy: state?.policy || { maxNonTestFiles: 5, maxNetLines: 150 },
                  sealedBaselineFiles: state?.sealedBaselineFiles || []
                }),
                null,
                2
              )
            };
          }
          if (input.action === "bundle-evidence") {
            if (!input.cveId) throw new Error("cveId is required");
            const cveId = String(input.cveId).toUpperCase();
            const payload = JSON.parse(input.payloadJson || "{}");
            if (!payload.architecturalImpact) {
              try {
                const det = await detectAdapter(dir);
                const repoMap = buildRepoMap(dir, { ecosystem: det.ecosystem });
                const inv = await det.adapter.inventory(dir, { skipMavenExec: true });
                const persisted = state?.cves?.[cveId] || {};
                const finding = normalizeScaInput(
                  [{ cveId, packageKey: payload.packageKey || persisted.packageKey, installedVersion: payload.installedVersion || persisted.installedVersion }],
                  { format: "csv", repoInventory: inv }
                )[0];
                const slice = queryDependencySlice(repoMap, {
                  repoDir: dir,
                  importPrefixes: finding.importPrefixes || [],
                  symbolPatterns: finding.vulnerableSymbols || [],
                  maxTokens: 1500
                });
                payload.architecturalImpact = computeArchitecturalImpact({
                  repoMap,
                  slice,
                  reachability: payload.reachability || { status: persisted.reachability },
                  finding,
                  track: payload.track || persisted.track
                });
              } catch {
                // Keep best-effort payload if adapter detection unavailable
              }
            }
            return { content: JSON.stringify(writeEvidenceBundle(dir, cveId, payload)) };
          }
          if (input.action === "session-summary") {
            const results = JSON.parse(input.payloadJson || "[]");
            return { content: compactJson({ summaryPath: writeSessionSummary(dir, results) }) };
          }
          if (input.action === "human-review-report") {
            const payload = JSON.parse(input.payloadJson || "{}");
            let blastRadius = payload.blastRadius || null;
            if (!blastRadius) {
              try {
                blastRadius = measureBlastRadius(dir, {
                  policy: state?.policy || { maxNonTestFiles: 5, maxNetLines: 150 },
                  sealedBaselineFiles: state?.sealedBaselineFiles || []
                });
              } catch {
                blastRadius = null;
              }
            }
            return {
              content: compactJson(
                writeHumanReviewReport(dir, {
                  blastRadius,
                  buildStatus: payload.buildStatus || null,
                  buildDetail: payload.buildDetail || null,
                  testVerificationSummary: payload.testVerificationSummary || null
                })
              )
            };
          }
          if (["ontology-bootstrap", "ontology-certify", "ontology-check-drift", "record-sdlc-link"].includes(input.action)) {
            return { content: compactJson(await executeFossTool("foss_audit", input, workspaceDir)) };
          }
          throw new Error(`Unsupported action: ${input.action}`);
        }
      });

      tools.add({
        name: "foss_test_gen",
        options: pinnedOpts,
        description:
          "Polyglot test-case generator & confidence scorer for Track D major version upgrades and Track E no-fix/EOL library removal or replacement. Actions: plan (6-dimension test matrix), scaffold (runnable ecosystem-native test code), confidence (0-100% upgrade/removal readiness score).",
        input: {
          type: "object",
          properties: {
            action: { type: "string", enum: ["plan", "scaffold", "confidence"] },
            targetDir: { type: "string", description: "Target repository directory" },
            cveId: { type: "string", description: "CVE identifier" },
            writeToTestDir: {
              type: "boolean",
              description: "When true on scaffold, writes the test directly into the repo's test directory (never overwrites sealed baseline files)"
            },
            threshold: { type: "number", description: "Confidence readiness threshold percentage (default 80)" },
            apiDiffReport: { type: "string", description: "Optional upstream API diff snippet for Track D breaking changes" }
          },
          required: ["action", "targetDir", "cveId"]
        },
        async execute(input: any) {
          const dir = path.resolve(workspaceDir, input.targetDir);
          const cveId = String(input.cveId).toUpperCase();
          const det = await detectAdapter(dir);
          const repoMap = buildRepoMap(dir, { ecosystem: det.ecosystem });
          const inv = await det.adapter.inventory(dir, { skipMavenExec: true });
          const state = loadState(dir);
          const persisted = state?.cves?.[cveId] || {};
          const finding = normalizeScaInput(
            [{ cveId, packageKey: persisted.packageKey, installedVersion: persisted.installedVersion }],
            { format: "csv", repoInventory: inv }
          )[0];
          const reach = await det.adapter.reachability(dir, finding, { coConsumers: inv.coConsumers });
          const route = classifyTrack(finding, reach, { minEolMonths: state?.policy?.minEolMonths ?? 3 });
          const track = persisted.track || route.track;
          finding.targetVersion = persisted.targetVersion || route.targetVersion;

          const plan = generateTestPlan({
            repoDir: dir,
            repoMap,
            ecosystem: det.ecosystem,
            track,
            finding,
            apiDiffReport: input.apiDiffReport || null
          });

          if (input.action === "plan") {
            return { content: JSON.stringify(plan) };
          }
          if (input.action === "scaffold") {
            const scaf = scaffoldTestCases({
              repoDir: dir,
              repoMap,
              ecosystem: det.ecosystem,
              plan,
              writeToTestDir: Boolean(input.writeToTestDir),
              sealedBaselineFiles: state?.sealedBaselineFiles || []
            });
            return { content: compactJson({ ...scaf, planMdPath: plan.planMdPath }) };
          }
          if (input.action === "confidence") {
            const conf = evaluateTestConfidence({
              repoDir: dir,
              repoMap,
              plan,
              threshold: Number(input.threshold || 80)
            });
            return { content: compactJson(conf) };
          }
          throw new Error(`Unsupported action: ${input.action}`);
        }
      });

      const fossQuerySchema = FOSS_TOOL_SCHEMAS.find((s: any) => s.name === "foss_query");
      if (fossQuerySchema) {
        tools.add({
          name: "foss_query",
          options: pinnedOpts,
          description: fossQuerySchema.description,
          input: fossQuerySchema.inputSchema as any,
          async execute(input: any) {
            return { content: compactJson(await executeFossTool("foss_query", input, workspaceDir)) };
          }
        });
      }
    });
  }
});
