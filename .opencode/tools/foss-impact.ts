import { tool } from "@opencode-ai/plugin";
import path from "node:path";
import { detectAdapter } from "../../harness/lib/adapter-loader.mjs";
import { analyzeMajorUpgradeImpact, generateNoFixProposal } from "../../harness/lib/impact-analyzer.mjs";
import { buildRepoMap } from "../../harness/lib/repo-map.mjs";
import { classifyTrack, normalizeScaInput } from "../../harness/lib/sca-normalizer.mjs";
import { PHASES, TRACKS, loadState, transitionPhase } from "../../harness/lib/state-machine.mjs";

export default tool({
  description:
    "Deep-dive analyzer for Track D (Major upgrades: coverage gap, transitive conflicts, breaking APIs, supplemented test proposal) and Track E (No upstream fix: 5-option banking remediation plan proposal).",
  args: {
    targetDir: tool.schema.string().describe("Target repository directory"),
    cveId: tool.schema.string().describe("Target CVE identifier"),
    skipMavenExec: tool.schema.boolean().default(false).describe("Set true only when Maven dependency:tree cannot run"),
    apiDiffReport: tool.schema.string().optional().describe("Optional upstream japicmp/revapi/tsc API diff snippet"),
    failureDiagnostics: tool.schema.string().optional().describe("Optional diagnostics when escalating after 3 failed repair attempts")
  },
  async execute(args, context) {
    const dir = path.resolve(context.directory || process.cwd(), args.targetDir);
    const cveId = args.cveId.toUpperCase();
    const det = await detectAdapter(dir);
    const repoMap = buildRepoMap(dir, { ecosystem: det.ecosystem });
    const inv = await det.adapter.inventory(dir, { skipMavenExec: Boolean(args.skipMavenExec) });
    const state = loadState(dir);
    const persisted = state?.cves?.[cveId] || {};
    const finding = normalizeScaInput(
      [{ cveId, packageKey: persisted.packageKey, installedVersion: persisted.installedVersion }],
      { format: "csv", repoInventory: inv }
    )[0];
    const reach = await det.adapter.reachability(dir, finding, { coConsumers: inv.coConsumers });
    const route = classifyTrack(finding, reach, { minEolMonths: state?.policy?.minEolMonths ?? 3 });
    finding.targetVersion = persisted.targetVersion || route.targetVersion;

    if (route.track === TRACKS.NO_FIX_REMEDIATION_PLAN || args.failureDiagnostics) {
      const prop = generateNoFixProposal({
        repoDir: dir,
        repoMap,
        finding,
        reachability: reach,
        failureDiagnostics: args.failureDiagnostics || null
      });
      try {
        transitionPhase(dir, cveId, PHASES.PROPOSAL_READY);
      } catch {
        // Already in PROPOSAL_READY or session not initialized
      }
      return JSON.stringify(
        {
          mode: "TRACK_E_NO_FIX_PROPOSAL",
          markdownPath: prop.markdownPath,
          jsonPath: prop.jsonPath,
          recommendedOption: prop.recommendedOption
        },
        null,
        2
      );
    }

    const impact = analyzeMajorUpgradeImpact({
      repoDir: dir,
      repoMap,
      finding,
      reachability: reach,
      apiDiffReport: args.apiDiffReport || null
    });
    try {
      transitionPhase(dir, cveId, PHASES.IMPACT_ASSESSED, { impactAssessed: true });
    } catch {
      // Already assessed
    }
    return JSON.stringify({ mode: "TRACK_D_MAJOR_IMPACT", ...impact }, null, 2);
  }
});
