import { tool } from "@opencode-ai/plugin";
import fs from "node:fs";
import path from "node:path";
import { detectAdapter } from "../../harness/lib/adapter-loader.mjs";
import { groupByRepo, parseCiCsvFile } from "../../harness/lib/csv-intake.mjs";
import { acquireRepo } from "../../harness/lib/repo-manager.mjs";
import { buildRepoMap } from "../../harness/lib/repo-map.mjs";
import { classifyTrack, compareVersions, normalizeScaInput } from "../../harness/lib/sca-normalizer.mjs";
import { PHASES, initSession, loadState, registerCve, transitionPhase } from "../../harness/lib/state-machine.mjs";

export default tool({
  description:
    "Polyglot SCA/CSV triage and read-only rescan tool. Parses CI SAST/SCA CSV reports (github_url, cve_id) or CycloneDX/OSV/Trivy/SARIF, filters per-repo, runs reachability, enforces SemVer minor-first + >=3-month EOL horizon, and routes CVEs into Tracks A-E.",
  args: {
    action: tool.schema
      .enum(["batch-csv", "triage-repo", "rescan"])
      .describe("batch-csv for portfolio CSV intake, triage-repo for a single target, rescan for read-only Oracle 4 verification"),
    csvPath: tool.schema.string().optional().describe("Path to CI CSV report"),
    repoMapPath: tool.schema.string().optional().describe("Optional JSON mapping github_url -> local path"),
    repoUrl: tool.schema.string().optional().describe("Optional repository URL to filter multi-repo CSV rows"),
    targetDir: tool.schema.string().optional().describe("Target repository directory (for triage-repo / rescan)"),
    scaReportPath: tool.schema.string().optional().describe("Optional repo SCA JSON report path"),
    cveId: tool.schema.string().optional().describe("Target CVE ID (for read-only rescan)"),
    minEolMonths: tool.schema.number().default(3).describe("Minimum remaining OSS EOL support window in months")
  },
  async execute(args, context) {
    const base = context.directory || process.cwd();
    if (args.action === "batch-csv") {
      if (!args.csvPath) throw new Error("csvPath is required for batch-csv");
      const { rows, warnings } = parseCiCsvFile(path.resolve(base, args.csvPath));
      const grouped = groupByRepo(rows);
      const repoMap = args.repoMapPath ? JSON.parse(fs.readFileSync(path.resolve(base, args.repoMapPath), "utf8")) : {};
      const workRoot = path.resolve(base, ".foss-remediator/workspaces");
      const runId = new Date().toISOString().slice(0, 10);
      const repos = [];
      for (const [repoUrl, repoRows] of grouped.entries()) {
        const acq = acquireRepo(repoUrl, { workRoot, repoMap, runId });
        if (!loadState(acq.repoDir)) {
          initSession(acq.repoDir, { ecosystem: "pending", repoUrl, branch: acq.branch });
        }
        repos.push({ ...acq, cves: repoRows.map((r) => r.cveId) });
      }
      return JSON.stringify({ runId, totalRows: rows.length, warnings, repositories: repos }, null, 2);
    }

    const dir = path.resolve(base, args.targetDir || ".");
    const det = await detectAdapter(dir);

    if (args.action === "rescan") {
      if (!args.cveId) throw new Error("cveId is required for rescan");
      const cveId = args.cveId.toUpperCase();
      const inv = await det.adapter.inventory(dir, { skipMavenExec: false });
      const persisted = loadState(dir)?.cves?.[cveId] || {};
      const finding = normalizeScaInput([{ cveId, packageKey: persisted.packageKey }], { format: "csv", repoInventory: inv })[0];
      const minFixed = finding.fixedVersions?.length ? [...finding.fixedVersions].sort(compareVersions)[0] : null;
      const cleared = !finding.installedVersion || (minFixed ? compareVersions(finding.installedVersion, minFixed) >= 0 : false);
      return JSON.stringify(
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
      );
    }

    buildRepoMap(dir, { ecosystem: det.ecosystem });
    const inv = await det.adapter.inventory(dir, { skipMavenExec: false });
    const existingState = loadState(dir);
    const filterRepoUrl = args.repoUrl || existingState?.repoUrl || null;

    let rawInput: any;
    let format = "auto";
    if (args.csvPath) {
      const parsed = parseCiCsvFile(path.resolve(base, args.csvPath)).rows;
      rawInput = filterRepoUrl ? parsed.filter((r) => r.repoUrl === filterRepoUrl) : parsed;
      format = "csv";
    } else {
      const reportFile = path.resolve(dir, args.scaReportPath || "sca-report.json");
      rawInput = JSON.parse(fs.readFileSync(reportFile, "utf8"));
    }

    const minEolMonths = args.minEolMonths ?? 3;
    if (!existingState) {
      initSession(dir, { ecosystem: det.ecosystem, repoUrl: filterRepoUrl, policy: { minEolMonths } });
    }

    const findings = normalizeScaInput(rawInput, { format, repoInventory: inv });
    const triaged = [];
    for (const f of findings) {
      const reach = await det.adapter.reachability(dir, f, { coConsumers: inv.coConsumers });
      const route = classifyTrack(f, reach, { minEolMonths });
      const prevPhase = loadState(dir)?.cves?.[f.cveId]?.phase;
      registerCve(dir, {
        cveId: f.cveId,
        packageKey: f.packageKey,
        installedVersion: f.installedVersion,
        targetVersion: route.targetVersion,
        track: route.track,
        tier: route.tier,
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

    return JSON.stringify({ ecosystem: det.ecosystem, repoUrl: filterRepoUrl, resolutionSource: inv.resolutionSource, triaged }, null, 2);
  }
});
